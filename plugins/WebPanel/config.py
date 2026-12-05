"""Config registry for WebPanel -- a LAN-only, authenticated web
dashboard for shild-py. See plugin.py's module docstring for the full
read/write boundary -- most of the panel is still read-only, but
`writeEnabled` (below) arms a small, explicitly allowlisted set of write
routes under /panel/controls/ (see controls.py's own module docstring
for exactly what that allowlist covers).

Nothing registered here is a credential. The panel's username/password
hash live in runtime/secrets.json (see secrets.py), specifically so an
admin's `@config` dump can never leak them -- runtime/shildpy.conf is
world-readable (mode 0664) and already demonstrates why: as of
2026-08-06 it holds this project's live Libera NickServ and Undernet X
passwords in cleartext.
"""
from __future__ import annotations

from supybot import conf, registry

try:
    from supybot.i18n import PluginInternationalization
    _ = PluginInternationalization("WebPanel")
except ImportError:
    _ = lambda x: x  # noqa: E731


def configure(advanced):
    conf.registerPlugin("WebPanel", True)


WebPanel = conf.registerPlugin("WebPanel")

conf.registerGlobalValue(
    WebPanel, "enable",
    registry.Boolean(False, _(
        """Whether the web panel's HTTP routes are hooked at all. False
        by default -- inert until deliberately turned on. Toggling this
        live via @config hooks/unhooks immediately, no reload needed
        (see plugin.py's _configCallback).""")),
)

conf.registerGlobalValue(
    WebPanel, "secretsPath",
    registry.String("secrets.json", _(
        """Path to the gitignored local secrets file holding
        web_panel_user/web_panel_password_hash, resolved relative to the
        bot's own working directory (runtime/, since it's started via
        `cd runtime && supybot shildpy.conf`) -- NOT relative to the repo
        root, so this must be "secrets.json", not "runtime/secrets.json".
        Getting this wrong silently disabled Shild's and GitHubWatch's
        own secrets loading before it was caught (see CLAUDE.md) -- here
        it fails closed instead (no credentials means the panel refuses
        every request, see secrets.py), so the failure mode is at least
        visible rather than silent.""")),
)

conf.registerGlobalValue(
    WebPanel, "allowedHosts",
    registry.SpaceSeparatedListOfStrings(
        ["127.0.0.1:8080", "localhost:8080"], _(
        """Space-separated allowlist of acceptable HTTP Host header
        values. Any request whose Host isn't in this list is rejected
        with 400 BEFORE authentication is even checked. This is the
        entire defense against DNS rebinding: without it, a website you
        merely visit could resolve its own hostname to this box's LAN IP
        and reach the panel through your own browser, which would attach
        your logged-in session. If the panel is
        bound to a LAN IP (see scripts/bootstrap_runtime.py's
        HTTP_BIND4), that IP:port must be added here too or every
        request will 400.""")),
)

conf.registerGlobalValue(
    WebPanel, "sessionIdleMinutes",
    registry.PositiveInteger(30, _(
        """How long (minutes) a login session may sit unused before it
        ends. A self-refreshing live page counts as use. Only read at
        plugin load/reload, not live.""")),
)

conf.registerGlobalValue(
    WebPanel, "sessionMaxMinutes",
    registry.PositiveInteger(720, _(
        """The longest (minutes) a login session lasts, however busy it
        is. Only read at plugin load/reload, not live.""")),
)

conf.registerGlobalValue(
    WebPanel, "maxAuthFailures",
    registry.PositiveInteger(5, _(
        """How many failed login attempts from the same client IP within
        60 seconds trigger a lockout (see authLockoutSecs). Only read at
        plugin load/reload, not live.""")),
)

conf.registerGlobalValue(
    WebPanel, "authLockoutSecs",
    registry.PositiveInteger(300, _(
        """How long (seconds) a client IP is locked out after
        maxAuthFailures failed attempts within a 60s window.
        Deliberately a lockout window rather than a per-request sleep()
        delay -- Limnoria's HTTP server handles requests serially, so
        sleeping inside a request handler would freeze the panel for
        every other client too, not just the one being throttled. Only
        read at plugin load/reload, not live.""")),
)

conf.registerGlobalValue(
    WebPanel, "channelLogDir",
    registry.String("", _(
        """Base directory to look for ChannelLogger's <network>/<channel>
        log files under. Empty (the default) derives it from Limnoria's
        own supybot.directories.log the same way ChannelLogger itself
        does (dirize("ChannelLogger")) -- one source of truth, only
        override this if channel logs live somewhere non-standard.""")),
)

conf.registerGlobalValue(
    WebPanel, "reportDir",
    registry.String("", _(
        """Directory to look for Shild's daily *-report.md/-summary.json
        files in. Empty (the default) derives it from
        supybot.plugins.Shild.report.dir if the Shild plugin's config is
        loaded, falling back to "daily_analysis" (relative to the bot's
        runtime/ working directory) if Shild's config isn't available at
        all -- so /panel/report degrades to "no reports found" rather
        than erroring when Shild isn't loaded.""")),
)

conf.registerGlobalValue(
    WebPanel, "logTailLines",
    registry.PositiveInteger(300, _(
        """Default number of lines shown on /panel/log/<network>/
        <channel>. A request's own ?n= query parameter can ask for more,
        clamped to this value -- see logTailMaxBytes for the hard byte
        cap that applies regardless of how many lines are requested.""")),
)

conf.registerGlobalValue(
    WebPanel, "logTailMaxBytes",
    registry.PositiveInteger(1048576, _(
        """Hard cap (bytes) on how much of a log file is ever read for a
        single /panel/log/<network>/<channel> request, regardless of
        ?n=. Without this a multi-GB log file (rotateLogs=False, or just
        a very long-lived channel) could be read entirely into memory by
        one request.""")),
)

conf.registerGlobalValue(
    WebPanel, "shadowDataPath",
    registry.String("", _(
        """Path to data/shadow_decisions.jsonl for /panel/scans. Empty
        (the default) derives it from supybot.plugins.Shild.shadowDataPath
        if Shild's config is loaded, falling back to
        "data/shadow_decisions.jsonl" otherwise -- one source of truth,
        same reasoning as reportDir above.""")),
)

conf.registerGlobalValue(
    WebPanel, "recentScansCount",
    registry.PositiveInteger(10, _(
        """Default number of recently-scanned hosts shown on
        /panel/scans. A request's own ?n= can ask for more, capped at
        100 regardless (see http.py) -- this is a convenience dashboard,
        not a full export tool; scripts/gate_report.py and direct
        shadow_decisions.jsonl access remain the way to analyze the full
        corpus.""")),
)

conf.registerGlobalValue(
    WebPanel, "historyMaxRows",
    registry.PositiveInteger(200, _(
        """Maximum number of rows /panel/history renders per request,
        newest first, AFTER filtering. This caps what's displayed, not
        what's read -- each of the four source logs is always tail-read
        with its own bounded line/byte window regardless (see
        history.py), so a narrow filter still sees a useful window of
        history rather than only the newest N rows overall.""")),
)

conf.registerGlobalValue(
    WebPanel, "auditMaxRows",
    registry.PositiveInteger(200, _(
        """Maximum number of rows /panel/audit renders per request,
        newest first, AFTER filtering. Same split as historyMaxRows:
        this caps what's displayed, not what's read -- the audit log is
        always tail-read with its own bounded window (see
        audit_view.py), so a narrow filter still sees a useful window
        of entries rather than only the newest N rows overall.""")),
)

conf.registerGlobalValue(
    WebPanel, "summaryRefreshSecs",
    registry.PositiveInteger(300, _(
        """How often (seconds) /panel/stats' near-miss/distribution
        summary is recomputed in the background. Never computed on a
        request thread -- see plugins/WebPanel/stats.py's SummaryCache
        docstring for why. An idle bot recomputes nothing regardless of
        this value, since the underlying file's (mtime, size) is checked
        first.""")),
)

conf.registerGlobalValue(
    WebPanel, "gateRefreshSecs",
    registry.PositiveInteger(900, _(
        """How often (seconds) /panel/gate's pre/post-evidence-gate A/B
        report is recomputed in the background. Longer than
        summaryRefreshSecs by default since scripts/gate_report.py scans
        the WHOLE corpus by design (not a bounded tail), making it the
        more expensive of the two -- see stats.py's gate_report()
        wrapper.""")),
)

class DailySummaryHour(registry.NonNegativeInteger):
    """Restricts plugins.WebPanel.dailySummaryHour to a real hour of day
    (0-23) -- NonNegativeInteger alone would accept 47, which could never
    match a tm_hour and would silently disable the summary forever.
    Validates BEFORE delegating so a rejected value is never stored."""
    def setValue(self, v):
        try:
            hour = int(v)
        except (TypeError, ValueError):
            self.error(v)
        if hour < 0 or hour > 23:
            self.error(v)
        registry.NonNegativeInteger.setValue(self, hour)


class LivePreviewSource(registry.String):
    """Restricts plugins.WebPanel.livePreviewSource to a known set of
    values -- "logfile" (tail ChannelLogger's own file each refresh, no
    new data collection, nothing new held in memory) or "none" (disable
    the per-channel live view entirely; /panel/live/decisions, which
    doesn't depend on this, still works). A third "memory" mode (the
    plugin's own doPrivmsg/doJoin/etc. hooks feeding a small in-RAM
    ring buffer, covering channels with no ChannelLogger file too) was
    considered but not implemented in this phase -- "logfile" already
    covers the common case with strictly less new surface area; revisit
    only if a channel without logging enabled specifically needs a live
    view.
    """
    def setValue(self, v):
        if v not in ("logfile", "none"):
            raise registry.InvalidRegistryValue(
                'Value must be "logfile" or "none".')
        registry.String.setValue(self, v)

conf.registerGlobalValue(
    WebPanel, "livePreviewSource",
    LivePreviewSource("logfile", _(
        """Where /panel/live/<network>/<channel> gets its content from.
        "logfile" tails ChannelLogger's own file (see channelLogDir
        above) -- reuses the log-tailing code, adds no new data
        collection. "none" disables the per-channel live view (the
        cross-network Shild decision feed at /panel/live/decisions is
        unaffected either way).""")),
)

conf.registerGlobalValue(
    WebPanel, "liveLines",
    registry.PositiveInteger(40, _(
        """How many of the most recent lines are shown on
        /panel/live/<network>/<channel> each refresh.""")),
)

conf.registerGlobalValue(
    WebPanel, "liveRefreshSecs",
    registry.PositiveInteger(10, _(
        """How often (seconds) the live-preview pages
        (/panel/live/<network>/<channel> and /panel/live/decisions)
        auto-refresh, via a plain <meta http-equiv="refresh"> tag -- no
        JavaScript at all, which matters because the CSP set in http.py
        (default-src 'none', no script-src) means none could run anyway.
        Floored at 3 in code regardless of this value, so a
        misconfigured "0" or "1" can't turn the panel into a
        self-inflicted request flood.""")),
)

conf.registerGlobalValue(
    WebPanel, "liveDecisionsCount",
    registry.PositiveInteger(30, _(
        """How many recent events are shown on
        /panel/live/decisions (Shild's ContextStore.recent_global_events
        -- see plugins/Shild/context.py). Independent of
        recentScansCount, which reads a different data source
        (shadow_decisions.jsonl on disk, not the in-memory event
        ring).""")),
)

# ---------------------------------------------------------------------
# Parted-channel log retention (2026-08-10): a channel logged by
# ChannelLogger but no longer joined gets a "Parted -- deletes <date>"
# annotation on /panel/logs and /panel/live, and its whole log
# directory is deleted once partedRetentionDays have passed since it
# was FIRST observed parted. See plugins/WebPanel/parted.py for the
# tracking logic and http.py's run_parted_maintenance for the actual
# deletion. A channel rejoined before its retention window elapses has
# its tracking cleared -- the deletion clock only ever starts once per
# part, never accumulates across repeated parts.
# ---------------------------------------------------------------------

conf.registerGlobalValue(
    WebPanel, "partedStatePath",
    registry.String("webpanel_parted.json", _(
        """Path to the persisted record of when each parted channel was
        first observed parted (see parted.py). Resolved relative to the
        bot's own working directory (runtime/) -- do NOT prefix with
        "runtime/" (see Shild's budgetPath/secretsPath docstrings for
        the double-"runtime/" bug this exact mistake caused there).""")),
)

conf.registerGlobalValue(
    WebPanel, "partedRetentionDays",
    registry.PositiveInteger(7, _(
        """How many days after a channel is first observed parted its
        log directory is deleted. This is a real, irreversible file
        deletion -- raise this if channel logs should be kept around
        longer after parting for any reason.""")),
)

conf.registerGlobalValue(
    WebPanel, "partedCheckIntervalSecs",
    registry.PositiveInteger(3600, _(
        """How often (seconds) the parted-channel check runs: comparing
        every logged channel against each connected network's current
        join list, updating the "Parted -- deletes <date>" tracking,
        and deleting any channel's logs whose partedRetentionDays has
        elapsed. Runs on Limnoria's main thread (cheap: a directory
        listing plus small JSON read/write, not the request path), only
        while the panel itself is enabled.""")),
)

# ---------------------------------------------------------------------
# Controls (write surface, 2026-08-24): kill switches, per-channel
# toggles, SpamGuard terms, Shild's ignore list. See
# plugins/WebPanel/controls.py's module docstring for the allowlist this
# is scoped to, and CLAUDE.md's WebPanel section for the full design
# (CSRF, Origin/Referer check, the registry-node-creation-race the
# peek/warm split exists to avoid).
# ---------------------------------------------------------------------

conf.registerGlobalValue(
    WebPanel, "writeEnabled",
    registry.Boolean(False, _(
        """Master arm switch for every POST route under /panel/controls/.
        False by default -- ships fully wired but completely dead until
        deliberately turned on, same convention as
        plugins.Shild.protection.killSwitch. Checked FIRST in doPost,
        before even the Host/auth gate, so a disabled panel is a hard
        wall regardless of anything else.""")),
)

conf.registerGlobalValue(
    WebPanel, "announceChanges",
    registry.Boolean(True, _(
        """Whether every successful write through the panel is also
        announced once in IRC -- a single "[panel] <who> <what>" line in
        each concerned network's report channel (Shild's relayChannel
        for that network, else SpamGuard's; see plugins/WebPanel/
        announce.py for the routing/message/rate-limit rules). Global
        changes go to every connected network's report channel; a
        per-channel change only to its own network's. Read live per
        write, so toggling it takes effect on the very next change.""")),
)

conf.registerGlobalValue(
    WebPanel, "dailySummaryEnabled",
    registry.Boolean(True, _(
        """Whether the bot posts a once-a-day "[daily] ..." summary of the
        last 24 hours to each connected network's report channel (the same
        channel change announcements use -- Shild's relayChannel for that
        network, else SpamGuard's; see plugins/WebPanel/dailysummary.py
        for what is counted and plugins/WebPanel/plugin.py's
        _daily_summary_tick for the scheduling/state rules). Independent
        of `enable`: this is an IRC feature, not a web one, so it runs
        whenever the plugin is loaded even with the panel's HTTP routes
        off. Read live on every tick.""")),
)

conf.registerGlobalValue(
    WebPanel, "dailySummaryHour",
    DailySummaryHour(8, _(
        """Hour of day (0-23, server-local time -- the same clock cron and
        every timestamp in this deployment use) at which the daily
        summary is sent. The check runs every 60 seconds, so the actual
        send lands within a minute of the hour; a bot that was down (or
        had not yet sent that day) catches up at the first tick at or
        after this hour, and each network is still sent to at most once
        per day across restarts/reloads (see dailySummaryStatePath).
        Read live on every tick.""")),
)

conf.registerGlobalValue(
    WebPanel, "dailySummaryStatePath",
    registry.String("webpanel_daily_summary.json", _(
        """Where the per-network "last summary sent" dates are persisted,
        so a restart or plugin reload never sends the same day's summary
        twice (and a network that had nothing to report still counts as
        sent). Resolved relative to the bot's own working directory
        (runtime/) -- do NOT prefix with "runtime/" (see the
        budgetPath/secretsPath docstrings elsewhere in this codebase for
        the double-"runtime/" bug this exact mistake caused before).""")),
)

conf.registerGlobalValue(
    WebPanel, "csrfTokenTtlSecs",
    registry.PositiveInteger(1800, _(
        """Rounding bucket (seconds) for the CSRF token embedded in every
        controls form -- see csrf.py's TokenSigner. A token remains valid
        for between csrfTokenTtlSecs and 2x csrfTokenTtlSecs after being
        rendered (the current-plus-previous-bucket tolerance), so an
        admin who leaves a form open for a while doesn't hit a confusing
        expiry the moment they submit it. Only read at plugin
        load/reload -- a @reload WebPanel invalidates every currently
        open form, since the signing key itself is also regenerated
        then (see http.py's __init__).""")),
)

conf.registerGlobalValue(
    WebPanel, "controlsWarmIntervalSecs",
    registry.PositiveInteger(60, _(
        """How often (seconds) the main-thread "warm" pass runs, which
        pre-creates the registry nodes every per-channel toggle write
        needs (see controls.py's own docstring for exactly why this must
        happen on the main IRC thread, never the HTTP thread) and
        refreshes the channel picker shown on /panel/controls. Runs with
        now=True at plugin load, so the first controls page load after a
        restart doesn't have to wait a full interval.""")),
)

conf.registerGlobalValue(
    WebPanel, "humanReviewsPath",
    registry.String("", _(
        """Path to Shild's human_reviews.jsonl -- the verdict log shared
        by the `shildreview` IRC command and /panel/history's Right/Wrong
        buttons (plugins.Shild.humanReviewsPath is the source of truth;
        empty derives from it, falling back to
        "data/human_reviews.jsonl" when Shild's config isn't loaded, same
        pattern as shadowDataPath). Read by /panel/history to show each
        ban's existing verdict.""")),
)

conf.registerGlobalValue(
    WebPanel, "auditPath",
    registry.String("data/webpanel_actions.jsonl", _(
        """Where every successful write action (kill switch flip,
        ignore-list change, term add/remove, channel toggle) is recorded
        -- who, what, when, from which client IP. Resolved relative to
        the bot's own working directory (runtime/), so this must stay a
        bare path (no "runtime/" prefix -- see the budgetPath/
        secretsPath docstrings elsewhere in this codebase for the
        double-"runtime/" bug this exact mistake caused before). Log
        only -- the IRC announcement for these actions is a separate,
        one-line "[panel] ..." message (announceChanges below), not a
        copy of this record.""")),
)
