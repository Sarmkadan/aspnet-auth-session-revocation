using System.Globalization;
using Microsoft.Data.Sqlite;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// SQLite implementation of <see cref="ISessionRegistry"/> and <see cref="IRevocationStore"/>.
/// The schema is created on first use. File-backed stores switch the database to WAL journal mode so readers and a writer
/// can run concurrently; every connection waits up to 5 seconds on a lock before failing with SQLITE_BUSY.
/// Timestamps are stored as Unix milliseconds.
/// </summary>
public sealed class SqliteSessionStore : ISessionRegistry, IRevocationStore, IDisposable
{
    private const string Schema = """
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT NOT NULL PRIMARY KEY,
            user_id    TEXT NOT NULL,
            device     TEXT NULL,
            issued_at  INTEGER NOT NULL,
            last_seen  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions (user_id);
        CREATE TABLE IF NOT EXISTS revoked_sessions (
            session_id TEXT NOT NULL PRIMARY KEY,
            revoked_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS revocation_epochs (
            user_id    TEXT NOT NULL PRIMARY KEY,
            not_before INTEGER NOT NULL
        );
        """;

    private readonly string _connectionString;
    private readonly bool _inMemory;
    private readonly SemaphoreSlim _initLock = new(1, 1);
    private SqliteConnection? _keepAlive;
    private volatile bool _initialized;

    /// <summary>Initializes a new instance of the <see cref="SqliteSessionStore"/> class.</summary>
    /// <param name="connectionString">SQLite connection string, for example <c>Data Source=sessions.db</c>. An in-memory database
    /// (<c>:memory:</c>, empty <c>Data Source</c>, or <c>Mode=Memory</c> without <c>Cache=Shared</c>) is replaced by a unique
    /// shared-cache database owned by this instance, so each store is isolated and all its connections see the same data.</param>
    public SqliteSessionStore(string connectionString)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        var builder = new SqliteConnectionStringBuilder(connectionString);
        if (IsPrivateInMemory(builder))
        {
            builder.DataSource = $"session-revocation-{Guid.NewGuid():N}";
            builder.Mode = SqliteOpenMode.Memory;
            builder.Cache = SqliteCacheMode.Shared;
        }

        _inMemory = builder.Mode == SqliteOpenMode.Memory || IsMemoryDataSource(builder.DataSource);
        _connectionString = _inMemory ? builder.ConnectionString : connectionString;
    }

    private static bool IsMemoryDataSource(string dataSource) => dataSource is "" or ":memory:";

    private static bool IsPrivateInMemory(SqliteConnectionStringBuilder builder) =>
        IsMemoryDataSource(builder.DataSource) || (builder.Mode == SqliteOpenMode.Memory && builder.Cache != SqliteCacheMode.Shared);

    /// <inheritdoc />
    public async Task RegisterAsync(SessionInfo session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO sessions (session_id, user_id, device, issued_at, last_seen)
            VALUES ($sid, $uid, $device, $issued, $seen)
            ON CONFLICT(session_id) DO UPDATE SET device = excluded.device,
                issued_at = excluded.issued_at, last_seen = excluded.last_seen
            WHERE sessions.user_id = excluded.user_id;
            """;
        cmd.Parameters.AddWithValue("$sid", session.SessionId);
        cmd.Parameters.AddWithValue("$uid", session.UserId);
        cmd.Parameters.AddWithValue("$device", (object?)session.Device ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$issued", session.IssuedAt.ToUnixTimeMilliseconds());
        cmd.Parameters.AddWithValue("$seen", session.LastSeen.ToUnixTimeMilliseconds());
        var affected = await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        if (affected == 0)
        {
            throw new InvalidOperationException("Session id already belongs to another user.");
        }
    }

    /// <inheritdoc />
    public async Task<SessionInfo?> GetAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = SelectSessions + " WHERE s.session_id = $sid;";
        cmd.Parameters.AddWithValue("$sid", sessionId);
        var list = await ReadSessionsAsync(cmd, cancellationToken).ConfigureAwait(false);
        return list.Count == 0 ? null : list[0];
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<SessionInfo>> ListByUserAsync(string userId, bool includeRevoked = false, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = SelectSessions + " WHERE s.user_id = $uid" +
            (includeRevoked ? string.Empty : " AND r.session_id IS NULL") +
            " ORDER BY s.issued_at DESC;";
        cmd.Parameters.AddWithValue("$uid", userId);
        return await ReadSessionsAsync(cmd, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task TouchAsync(string sessionId, DateTimeOffset seenAt, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE sessions SET last_seen = $seen WHERE session_id = $sid AND last_seen < $seen;";
        cmd.Parameters.AddWithValue("$sid", sessionId);
        cmd.Parameters.AddWithValue("$seen", seenAt.ToUnixTimeMilliseconds());
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "INSERT OR IGNORE INTO revoked_sessions (session_id, revoked_at) VALUES ($sid, $at);";
        cmd.Parameters.AddWithValue("$sid", sessionId);
        cmd.Parameters.AddWithValue("$at", revokedAt.ToUnixTimeMilliseconds());
        return await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1;
    }

    /// <inheritdoc />
    public async Task<bool> IsSessionRevokedAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM revoked_sessions WHERE session_id = $sid;";
        cmd.Parameters.AddWithValue("$sid", sessionId);
        return await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) is not null;
    }

    /// <inheritdoc />
    public async Task SetEpochAsync(RevocationEpoch epoch, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(epoch);
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO revocation_epochs (user_id, not_before) VALUES ($uid, $nb)
            ON CONFLICT(user_id) DO UPDATE SET not_before = excluded.not_before
            WHERE excluded.not_before > revocation_epochs.not_before;
            """;
        cmd.Parameters.AddWithValue("$uid", epoch.UserId);
        cmd.Parameters.AddWithValue("$nb", epoch.NotBefore.ToUnixTimeMilliseconds());
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<RevocationEpoch?> GetEpochAsync(string userId, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT not_before FROM revocation_epochs WHERE user_id = $uid;";
        cmd.Parameters.AddWithValue("$uid", userId);
        var value = await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
        return value is null
            ? null
            : new RevocationEpoch(userId, DateTimeOffset.FromUnixTimeMilliseconds(Convert.ToInt64(value, CultureInfo.InvariantCulture)));
    }

    /// <inheritdoc />
    public async Task<RevocationState> LoadStateAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        var sids = new List<string>();
        var epochs = new List<RevocationEpoch>();

        await using (var cmd = connection.CreateCommand())
        {
            cmd.CommandText = "SELECT session_id FROM revoked_sessions;";
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                sids.Add(reader.GetString(0));
            }
        }

        await using (var cmd = connection.CreateCommand())
        {
            cmd.CommandText = "SELECT user_id, not_before FROM revocation_epochs;";
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                epochs.Add(new RevocationEpoch(reader.GetString(0), DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1))));
            }
        }

        return new RevocationState(sids, epochs);
    }

    private const string SelectSessions = """
        SELECT s.session_id, s.user_id, s.device, s.issued_at, s.last_seen, r.revoked_at
        FROM sessions s LEFT JOIN revoked_sessions r ON r.session_id = s.session_id
        """;

    private static async Task<IReadOnlyList<SessionInfo>> ReadSessionsAsync(SqliteCommand cmd, CancellationToken cancellationToken)
    {
        var list = new List<SessionInfo>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            list.Add(new SessionInfo(
                reader.GetString(0),
                reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(3)),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(4)),
                reader.IsDBNull(5) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(5))));
        }

        return list;
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(_connectionString);
        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            await using (var pragma = connection.CreateCommand())
            {
                pragma.CommandText = "PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;";
                await pragma.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            if (!_initialized)
            {
                await _initLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    if (!_initialized)
                    {
                        if (_inMemory && _keepAlive is null)
                        {
                            var keepAlive = new SqliteConnection(_connectionString);
                            await keepAlive.OpenAsync(cancellationToken).ConfigureAwait(false);
                            _keepAlive = keepAlive;
                        }

                        await using var cmd = connection.CreateCommand();
                        cmd.CommandText = (_inMemory ? string.Empty : "PRAGMA journal_mode=WAL;\n") + Schema;
                        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                        _initialized = true;
                    }
                }
                finally
                {
                    _initLock.Release();
                }
            }

            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _keepAlive?.Dispose();
        _initLock.Dispose();
    }
}
