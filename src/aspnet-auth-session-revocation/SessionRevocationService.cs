using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// Result of validating a principal against the revocation state.
/// </summary>
public enum SessionCheckResult
{
    /// <summary>The principal is valid.</summary>
    Valid,

    /// <summary>The principal carries no session id and <see cref="SessionRevocationOptions.RequireSessionId"/> is set.</summary>
    MissingSessionId,

    /// <summary>The session was revoked.</summary>
    SessionRevoked,

    /// <summary>The credential was issued before the user's revocation epoch.</summary>
    EpochRevoked,

    /// <summary>
    /// The revocation store could not be read while the check needed it (the snapshot was stale or may hold the
    /// session) and <see cref="SessionRevocationOptions.FailOpen"/> is <c>false</c>.
    /// </summary>
    StoreUnavailable,
}

/// <summary>
/// Starts sessions, validates principals and performs revocations with auditing.
/// </summary>
public sealed partial class SessionRevocationService
{
    private readonly ISessionRegistry _registry;
    private readonly IRevocationStore _store;
    private readonly RevocationSnapshotProvider _snapshots;
    private readonly IEnumerable<IRevocationObserver> _observers;
    private readonly TimeProvider _time;
    private readonly SessionRevocationOptions _options;
    private readonly ILogger<SessionRevocationService> _logger;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastTouched = new(StringComparer.Ordinal);
    private static readonly TimeSpan ObserverTimeout = TimeSpan.FromSeconds(10);
    private DateTimeOffset _lastTouchSweep;

    /// <summary>Initializes a new instance of the <see cref="SessionRevocationService"/> class.</summary>
    /// <param name="registry">Session registry.</param>
    /// <param name="store">Revocation store.</param>
    /// <param name="snapshots">Snapshot provider.</param>
    /// <param name="observers">Audit observers.</param>
    /// <param name="time">Time provider.</param>
    /// <param name="options">Options.</param>
    /// <param name="logger">Logger.</param>
    public SessionRevocationService(
        ISessionRegistry registry,
        IRevocationStore store,
        RevocationSnapshotProvider snapshots,
        IEnumerable<IRevocationObserver> observers,
        TimeProvider time,
        IOptions<SessionRevocationOptions> options,
        ILogger<SessionRevocationService> logger)
    {
        _registry = registry;
        _store = store;
        _snapshots = snapshots;
        _observers = observers;
        _time = time;
        _options = options.Value;
        _logger = logger;
    }

    /// <summary>Starts and registers a new session. Put <see cref="SessionInfo.SessionId"/> into the <c>sid</c> claim.</summary>
    /// <param name="userId">The user id.</param>
    /// <param name="device">Device description, for example the User-Agent.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<SessionInfo> StartSessionAsync(string userId, string? device, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        var now = _time.GetUtcNow();
        var sid = Base64UrlEncode(RandomNumberGenerator.GetBytes(16));
        var session = new SessionInfo(sid, userId, Truncate(device, 256), now, now);
        await _registry.RegisterAsync(session, cancellationToken).ConfigureAwait(false);
        return session;
    }

    /// <summary>
    /// Gets the user id of a principal (configured claim type, then <c>sub</c>). Null or blank claim values are
    /// treated as absent; returns <c>null</c> when neither claim has a non-blank value.
    /// </summary>
    /// <param name="principal">The principal.</param>
    public string? GetUserId(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return FirstNonBlankClaim(principal, _options.UserIdClaimType) ?? FirstNonBlankClaim(principal, "sub");
    }

    /// <summary>
    /// Gets the session id of a principal (configured claim type, then <see cref="ClaimTypes.Sid"/>). Null or blank
    /// claim values are treated as absent; returns <c>null</c> when neither claim has a non-blank value.
    /// </summary>
    /// <param name="principal">The principal.</param>
    public string? GetSessionId(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return FirstNonBlankClaim(principal, _options.SessionIdClaimType) ?? FirstNonBlankClaim(principal, ClaimTypes.Sid);
    }

    private static string? FirstNonBlankClaim(ClaimsPrincipal principal, string claimType)
    {
        foreach (var claim in principal.FindAll(claimType))
        {
            if (!string.IsNullOrWhiteSpace(claim.Value))
            {
                return claim.Value;
            }
        }

        return null;
    }

    /// <summary>
    /// Validates a principal. Uses the snapshot on the hot path; the store is queried only on a filter hit
    /// or when the snapshot is stale.
    /// </summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="issuedAt">
    /// Exact issue time of the credential, for example the cookie <c>IssuedUtc</c>; compared at full precision.
    /// When <c>null</c>, the whole-second <c>iat</c> claim is used instead.
    /// </param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<SessionCheckResult> CheckAsync(ClaimsPrincipal principal, DateTimeOffset? issuedAt = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return issuedAt is null
            ? await CheckCoreAsync(principal, ReadIssuedAt(principal), issuedAtIsWholeSeconds: true, cancellationToken).ConfigureAwait(false)
            : await CheckCoreAsync(principal, issuedAt, issuedAtIsWholeSeconds: false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Validates a JWT principal whose issue time is the whole-second <c>iat</c> value. A credential in the same
    /// second as the user's epoch is accepted only when its <c>sid</c> session was registered at or after the epoch.
    /// </summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="iat">The <c>iat</c> value; its sub-second part is ignored.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    internal Task<SessionCheckResult> CheckJwtAsync(ClaimsPrincipal principal, DateTimeOffset? iat, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return CheckCoreAsync(principal, iat ?? ReadIssuedAt(principal), issuedAtIsWholeSeconds: true, cancellationToken);
    }

    private async Task<SessionCheckResult> CheckCoreAsync(ClaimsPrincipal principal, DateTimeOffset? issuedAt, bool issuedAtIsWholeSeconds, CancellationToken cancellationToken)
    {
        var userId = GetUserId(principal);
        var sid = GetSessionId(principal);
        var stale = _snapshots.IsStale;
        var snapshot = _snapshots.Current;

        if (userId is not null)
        {
            RevocationEpoch? epoch;
            if (stale)
            {
                var read = await TryReadStoreAsync(() => _store.GetEpochAsync(userId, cancellationToken)).ConfigureAwait(false);
                if (!read.Succeeded && !_options.FailOpen)
                {
                    return SessionCheckResult.StoreUnavailable;
                }

                epoch = read.Value;
            }
            else
            {
                epoch = snapshot.GetEpoch(userId);
            }

            // Without an issue time the credential cannot be proven newer than the epoch, so it is rejected.
            if (epoch is not null
                && (issuedAt is null || await IsEpochRejectedAsync(epoch, issuedAt.Value, issuedAtIsWholeSeconds, sid, cancellationToken).ConfigureAwait(false)))
            {
                return SessionCheckResult.EpochRevoked;
            }
        }

        if (sid is null)
        {
            return _options.RequireSessionId ? SessionCheckResult.MissingSessionId : SessionCheckResult.Valid;
        }

        if (stale || snapshot.MightBeRevoked(sid))
        {
            var read = await TryReadStoreAsync(() => _store.IsSessionRevokedAsync(sid, cancellationToken)).ConfigureAwait(false);
            if (!read.Succeeded && !_options.FailOpen)
            {
                return SessionCheckResult.StoreUnavailable;
            }

            if (read.Value)
            {
                return SessionCheckResult.SessionRevoked;
            }
        }

        await TouchAsync(sid, cancellationToken).ConfigureAwait(false);
        return SessionCheckResult.Valid;
    }

    /// <summary>
    /// Runs a store read made during a check. A failure is logged and reported as unsuccessful so the caller decides
    /// between failing closed and failing open; cancellation always propagates.
    /// </summary>
    private async Task<(bool Succeeded, T? Value)> TryReadStoreAsync<T>(Func<Task<T>> read)
    {
        try
        {
            return (true, await read().ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogStoreReadFailed(_logger, ex);
            return (false, default);
        }
    }

    private async Task<bool> IsEpochRejectedAsync(RevocationEpoch epoch, DateTimeOffset issuedAt, bool issuedAtIsWholeSeconds, string? sid, CancellationToken cancellationToken)
    {
        if (!issuedAtIsWholeSeconds)
        {
            return epoch.Rejects(issuedAt);
        }

        switch (epoch.ClassifyIat(issuedAt))
        {
            case IatVerdict.Reject:
                return true;
            case IatVerdict.Accept:
                return false;
            default:
                // Same second as the epoch: the iat cannot tell whether the credential came before or after it.
                // Only a session that was registered at or after the epoch proves the credential is newer.
                if (sid is null)
                {
                    return true;
                }

                var session = await _registry.GetAsync(sid, cancellationToken).ConfigureAwait(false);
                return session is null || session.IssuedAt < epoch.NotBefore;
        }
    }

    /// <summary>Revokes a single session.</summary>
    /// <param name="sessionId">The session id.</param>
    /// <param name="actor">Who revokes.</param>
    /// <param name="reason">Why.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns><c>true</c> when the session was active before.</returns>
    public async Task<bool> RevokeSessionAsync(string sessionId, string? actor = null, string? reason = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        var now = _time.GetUtcNow();
        _lastTouched.TryRemove(sessionId, out _);
        var changed = await _store.RevokeSessionAsync(sessionId, now, cancellationToken).ConfigureAwait(false);
        if (changed)
        {
            // The revocation is durable now; the caller's cancellation must not skip the snapshot refresh and audit.
            var session = await _registry.GetAsync(sessionId, CancellationToken.None).ConfigureAwait(false);
            await PublishAsync(new RevocationEvent(RevocationKind.Session, session?.UserId, [sessionId], actor, reason, now), CancellationToken.None).ConfigureAwait(false);
        }

        return changed;
    }

    /// <summary>Revokes all active sessions of a user except <paramref name="keepSessionId"/>.</summary>
    /// <param name="userId">The user id.</param>
    /// <param name="keepSessionId">Session to keep (usually the current one).</param>
    /// <param name="actor">Who revokes.</param>
    /// <param name="reason">Why.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Number of sessions revoked. When it is 0 nothing changed, so no event is published and the snapshot is not reloaded.</returns>
    public async Task<int> RevokeAllExceptAsync(string userId, string keepSessionId, string? actor = null, string? reason = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentException.ThrowIfNullOrEmpty(keepSessionId);
        var now = _time.GetUtcNow();
        var revoked = await RevokeListedAsync(userId, keepSessionId, now, cancellationToken).ConfigureAwait(false);
        if (revoked.Count > 0)
        {
            await PublishAsync(new RevocationEvent(RevocationKind.AllExceptCurrent, userId, revoked, actor, reason, now), cancellationToken).ConfigureAwait(false);
        }

        return revoked.Count;
    }

    /// <summary>
    /// Revokes every session of a user and stamps a new epoch, which also kills credentials that carry no
    /// session id or were never registered (password change, compromised account).
    /// </summary>
    /// <param name="userId">The user id.</param>
    /// <param name="actor">Who revokes.</param>
    /// <param name="reason">Why.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Number of registered sessions revoked.</returns>
    public async Task<int> RevokeUserAsync(string userId, string? actor = null, string? reason = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        var now = _time.GetUtcNow();
        await _store.SetEpochAsync(RevocationEpoch.At(userId, now), cancellationToken).ConfigureAwait(false);
        var revoked = await RevokeListedAsync(userId, null, now, cancellationToken).ConfigureAwait(false);
        await PublishAsync(new RevocationEvent(RevocationKind.User, userId, revoked, actor, reason, now), cancellationToken).ConfigureAwait(false);
        return revoked.Count;
    }

    private async Task<IReadOnlyList<string>> RevokeListedAsync(string userId, string? keep, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var sessions = await _registry.ListByUserAsync(userId, false, cancellationToken).ConfigureAwait(false);
        var revoked = new List<string>();
        foreach (var session in sessions)
        {
            if (string.Equals(session.SessionId, keep, StringComparison.Ordinal))
            {
                continue;
            }

            _lastTouched.TryRemove(session.SessionId, out _);
            if (await _store.RevokeSessionAsync(session.SessionId, now, cancellationToken).ConfigureAwait(false))
            {
                revoked.Add(session.SessionId);
            }
        }

        return revoked;
    }

    private async Task PublishAsync(RevocationEvent revocation, CancellationToken cancellationToken)
    {
        // Runs after the revocation is persisted, so the caller's token is deliberately not used here:
        // the snapshot refresh and the audit must complete even if the caller has gone away.
        LogRevoked(_logger, revocation.Kind, revocation.UserId, revocation.SessionIds.Count, revocation.Actor, revocation.Reason);

        try
        {
            await _snapshots.RefreshAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogSnapshotRefreshFailed(_logger, ex);
        }

        foreach (var observer in _observers)
        {
            // Each observer gets its own budget so one hung observer cannot starve the others.
            using var timeout = new CancellationTokenSource(ObserverTimeout, _time);
            try
            {
                await observer.OnRevokedAsync(revocation, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                LogObserverFailed(_logger, observer.GetType().Name, ex);
            }
        }
    }

    private async Task TouchAsync(string sid, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        EvictExpiredTouches(now);
        if (_lastTouched.TryGetValue(sid, out var last) && now - last < _options.LastSeenUpdateInterval)
        {
            return;
        }

        _lastTouched[sid] = now;
        try
        {
            await _registry.TouchAsync(sid, now, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Last-seen is bookkeeping: a failed write must not fail an otherwise valid request. The throttle entry
            // stays, so a failing registry is retried at most once per LastSeenUpdateInterval per session.
            LogLastSeenUpdateFailed(_logger, ex);
        }
    }

    /// <summary>
    /// Removes throttle entries that no longer suppress a write. Runs at most once per
    /// <see cref="SessionRevocationOptions.LastSeenUpdateInterval"/>, so the cache holds only sessions
    /// touched within the last interval.
    /// </summary>
    private void EvictExpiredTouches(DateTimeOffset now)
    {
        var interval = _options.LastSeenUpdateInterval;
        if (now - _lastTouchSweep < interval)
        {
            return;
        }

        _lastTouchSweep = now;
        foreach (var entry in _lastTouched)
        {
            if (now - entry.Value >= interval)
            {
                _lastTouched.TryRemove(entry);
            }
        }
    }

    internal int TouchCacheCount => _lastTouched.Count;

    internal static DateTimeOffset? ReadIssuedAt(ClaimsPrincipal principal)
    {
        var iat = principal.FindFirst("iat")?.Value;
        if (!decimal.TryParse(iat, NumberStyles.Float, CultureInfo.InvariantCulture, out var value))
        {
            return null;
        }

        // RFC 7519 NumericDate may be fractional; truncate to whole seconds.
        var seconds = Math.Floor(value);
        if (seconds < -62135596800m || seconds > 253402300799m)
        {
            return null;
        }

        return DateTimeOffset.FromUnixTimeSeconds((long)seconds);
    }

    internal static string? Truncate(string? value, int max)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var builder = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            if (!char.IsControl(c))
            {
                builder.Append(c);
            }
        }

        var cleaned = builder.ToString().Trim();
        if (cleaned.Length > max)
        {
            var length = max;
            if (char.IsHighSurrogate(cleaned[length - 1]))
            {
                length--;
            }

            cleaned = cleaned[..length];
        }

        return cleaned.Length == 0 ? null : cleaned;
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    [LoggerMessage(EventId = 2001, Level = LogLevel.Information, Message = "Session revocation {Kind}: user {UserId}, {Count} sessions, actor {Actor}, reason {Reason}")]
    private static partial void LogRevoked(ILogger logger, RevocationKind kind, string? userId, int count, string? actor, string? reason);

    [LoggerMessage(EventId = 2002, Level = LogLevel.Warning, Message = "Revocation observer {Observer} failed")]
    private static partial void LogObserverFailed(ILogger logger, string observer, Exception exception);

    [LoggerMessage(EventId = 2004, Level = LogLevel.Warning, Message = "Updating last-seen for a session failed; the request continues")]
    private static partial void LogLastSeenUpdateFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 2003, Level = LogLevel.Warning, Message = "Snapshot refresh after revocation failed")]
    private static partial void LogSnapshotRefreshFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 2005, Level = LogLevel.Warning, Message = "Revocation store read failed during a session check; the check fails closed unless FailOpen is set")]
    private static partial void LogStoreReadFailed(ILogger logger, Exception exception);
}
