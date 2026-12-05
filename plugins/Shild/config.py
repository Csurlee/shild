"""Config registry for the Shild plugin.

Everything network-sensitive (Ollama URL, classifier model path,
decision thresholds) is `opSettable=False` — a channel op should never
be able to repoint the bot at an arbitrary Ollama host (SSRF) or loosen
the thresholds that gate whether a decision even gets logged as
"would have acted". Only a global bot admin can change these, via
`@config` in a query/DCC, or by editing the .conf file directly.
"""
from __future__ import annotations

from supybot import conf, registry

try:
    from supybot.i18n import PluginInternationalization
    _ = PluginInternationalization("Shild")
except ImportError:
    _ = lambda x: x  # noqa: E731


def configure(advanced):
    conf.registerPlugin("Shild", True)


Shild = conf.registerPlugin("Shild")

conf.registerGroup(Shild, "ollama")
conf.registerGlobalValue(
    Shild.ollama, "enabled",
    registry.Boolean(True, _(
        """Whether the live decision path consults Ollama at all. Set False
        to run classifier-only (microseconds per decision, no worker
        round-trip for Ollama, no timeout/RAM pressure from a resident
        CPU-only LLM). Turned off 2026-08-06 after corpus analysis showed
        Ollama never once produced an acting decision across 4,479 shadow
        rows, while being the dominant cause of unusable (TimeoutError)
        data. A classifier read that isn't confident enough to act still
        resolves cleanly to allow (shildml.fusion.decide_raw's
        ollama_disabled path) -- it does NOT get relabeled degraded/
        unusable the way an unexpected Ollama failure does. Evidence
        gathering (Tier 0-3) is unaffected by this flag; only the Ollama
        HTTP call itself is skipped.""")),
)
conf.registerGlobalValue(
    Shild.ollama, "url",
    registry.String("http://localhost:11434", _("""Ollama API base URL.""")),
)
conf.registerGlobalValue(
    Shild.ollama, "model",
    registry.String("llama3.2:1b", _("""Ollama model name.""")),
)
conf.registerGlobalValue(
    Shild.ollama, "timeout",
    registry.PositiveFloat(45.0, _(
        """Ollama request timeout, in seconds. CPU-only inference for a
        realistic analysis prompt on llama3.2:1b measured 23-46s on this
        server's hardware (46s on a cold model reload, this box has only
        ~3.4GB RAM total) -- keep meaningful headroom above the high end or
        every decision degrades to fail-open (see shildml.fusion.decide)
        instead of getting a real answer. Raised from 30.0 on 2026-08-04
        after the shadow corpus showed ~59% of recent decisions degrading
        via TimeoutError even with maxConcurrency correctly capped at 1.""")),
)

conf.registerGroup(Shild, "classifier")
conf.registerGlobalValue(
    Shild.classifier, "modelPath",
    registry.String("models/shild_v2.npz", _("""Path to the classifier .npz artifact.""")),
)
conf.registerGlobalValue(
    Shild.classifier, "reloadCheckSecs",
    registry.PositiveInteger(300, _(
        """How often (seconds) to check whether the classifier artifact
        on disk has changed and hot-reload it.""")),
)

conf.registerGroup(Shild, "thresholds")
conf.registerGlobalValue(
    Shild.thresholds, "classifierAct",
    registry.Probability(0.85, _(
        """Classifier confidence required to skip consulting Ollama.""")),
)
conf.registerGlobalValue(
    Shild.thresholds, "ollamaAct",
    registry.Probability(0.75, _(
        """Ollama confidence required to treat its answer as an actionable decision.""")),
)
conf.registerGlobalValue(
    Shild.thresholds, "classifierActWithEvidence",
    registry.Probability(0.50, _(
        """Lower classifier-confidence bar used ONLY when independently
        corroborating host evidence (DNSBL, bogon, geo proxy/hosting, an
        AbuseIPDB/IPQS/Scamalytics score over threshold, an open proxy
        port) agrees with the classifier's own top ban/warn action -- see
        shildml.fusion._apply_escalation. Added 2026-08-09 after a real
        op (idefix) banned a hosting+proxy+open-port host on Undernet
        #windrop that Shild's own classifier read as ban at only 0.60
        confidence -- well under classifierAct (0.85) -- so it resolved
        to a silent allow with the corroborating evidence sitting unused
        in the record. Originally 0.55 (chosen from a 362-row corpus scan
        spanning confidence 0.40-0.73); lowered to 0.50 on 2026-08-10
        after a real near-miss (!shildcheck 192.0.2.1: classifier ban
        at 0.538, Scamalytics 100/100 fraud, missed the old bar by 1.2
        points) and a fresh corpus scan showing a substantial 0.50-0.55
        cluster (224 rows) sitting just outside it. 0.50 is the exact
        boundary the original analysis already drew between "reliable
        enough to consider" and "the weakest, least reliable tail"
        (0.40-0.50) -- see shildml/fusion.py's Thresholds docstring for
        the full reasoning. Never used alone -- evidence with no
        classifier agreement, or classifier confidence with no
        corroborating evidence, still cannot act via this path.""")),
)
conf.registerGlobalValue(
    Shild.thresholds, "classifierBanSecondaryFloor",
    registry.Probability(0.30, _(
        """2026-08-14: floor on the classifier's OWN ban-probability (not
        its top pick) for the "secondary-rank" evidence escalation
        sub-rule -- fires only when the classifier's top action was warn
        but ban was its clear second choice (ranked above allow) at or
        above this floor, AND hard evidence corroborates. Chosen from a
        real corpus slice the same day: three hosts (Spike77777, fietanre,
        tanami_) had ban as a 34-39% second choice, backed by hard
        evidence (an open proxy port, a real DroneBL hit, a bogon
        source) -- genuine near-misses the original top-pick-only
        escalation (classifierActWithEvidence above) could never reach.
        See shildml.fusion._apply_escalation and
        evidence.enableSecondaryBanEscalation below (the gate covering
        BOTH this and the separate extreme-evidence sub-rule).""")),
)

conf.registerGroup(Shild, "worker")
conf.registerGlobalValue(
    Shild.worker, "maxQueue",
    registry.PositiveInteger(8, _(
        """Maximum pending Ollama jobs before drop-oldest shedding kicks in.
        Kept small on purpose: this server's Ollama backend only runs one
        inference at a time regardless of maxConcurrency below (confirmed
        live -- every model's llama-server process launches with a single
        parallel slot), so at ~20-40s/request a large queue just builds a
        multi-minute backlog that pins the CPU instead of shedding load,
        which is what actually made the server unresponsive under a busy
        channel's traffic (see docs/DOCUMENTATION.md).""")),
)
conf.registerGlobalValue(
    Shild.worker, "maxConcurrency",
    registry.PositiveInteger(1, _(
        """Maximum concurrent Ollama requests. Set to match this server's
        real backend capacity (one inference at a time) rather than
        pretending to parallelize requests the Ollama process would just
        serialize anyway.""")),
)

conf.registerGlobalValue(
    Shild, "shadowDataPath",
    registry.String("data/shadow_decisions.jsonl", _(
        """Path to the shadow-mode decision JSONL log.""")),
)

conf.registerGlobalValue(
    Shild, "ignoreList",
    registry.SpaceSeparatedListOfStrings([], _(
        """Hosts Shild NEVER evaluates -- resolves straight to allow,
        skipping the classifier/evidence/Ollama pipeline entirely,
        regardless of what it would otherwise read as. For a known
        friend, the operator's own second bot, or anything else that
        shouldn't be judged. Manage live via
        `shildignore`/`shildunignore`/`shildlistignore` (owner-only,
        2026-08-10). Each entry is always a HOST, never a bare nick --
        `shildignore <nick>` resolves it to that nick's CURRENT host at
        the moment the command runs (same resolution `shildcheck` uses),
        a one-time snapshot, not a standing nick-based exemption (a nick
        can be taken by anyone). An ignored host's join/message still
        gets its own shadow_decisions.jsonl record (source="ignore"),
        but tagged label_quality="ignored" so it's never mistaken for a
        genuine "allow" training example -- see
        shildml.schema.load_training_rows.""")),
)

conf.registerGlobalValue(
    Shild, "auditMaxUsers",
    registry.PositiveInteger(25, _(
        """Maximum number of users needing a real third-party lookup
        (i.e. NOT already resolved by a trusted cloak/account, the
        ignore list, or a cached recent decision) that `shildaudit`
        will act on in one invocation. Above this, shildaudit REFUSES
        outright rather than truncating -- raise it deliberately via
        @config if you mean it. Deliberately well under the reputation
        worker's own queue capacity (see worker.py's maxQueue): that
        queue is shared with the LIVE join path and drops the OLDEST
        queued job when full, so a large audit sweep could silently
        discard real join evaluations queued behind it. Counts only
        genuinely-eligible users, not raw channel headcount -- a busy
        channel full of trusted cloaks can cost nothing regardless of
        size.""")),
)

conf.registerGroup(Shild, "decisionCache")
conf.registerGlobalValue(
    Shild.decisionCache, "enabled",
    registry.Boolean(True, _(
        """Whether a host's most recent fused decision is reused for a
        repeat join/message within decisionCache.ttlSecs, instead of
        re-running the full classifier+evidence pipeline and re-posting
        an identical [shadow] line -- added 2026-08-16 after a real
        flapping/reconnecting client re-triggered real AbuseIPDB/
        Scamalytics/proxyscan lookups every 15-90 seconds for the exact
        same host. Keyed by host, not (nick, host) -- see
        decision_cache.py's module docstring for why. Real enforcement
        still fires on a cache hit if newly eligible (op/killSwitch could
        have changed); only the shadow-log write and relay are skipped,
        since neither carries new information on a repeat.""")),
)
conf.registerGlobalValue(
    Shild.decisionCache, "ttlSecs",
    registry.PositiveFloat(7200.0, _(
        """How long a cached decision is reused before a repeat join/
        message from the same host gets a genuinely fresh evaluation
        again (2 hours by default -- raised from 30 minutes on
        2026-08-16 by user decision) -- long enough to absorb a
        flapping connection's reconnect burst, short enough that a host
        returning much later is still judged against current evidence,
        not a stale read.""")),
)

conf.registerGlobalValue(
    Shild, "enforcementLogPath",
    registry.String("data/enforcement_actions.jsonl", _(
        """Path to the JSONL log of real enforcement actions Shild itself
        took (kick+ban). Distinct from shadowDataPath (decisions, acted
        on or not) and moderationLogPath (actions OTHERS took) -- see
        plugins/Shild/collector.py's build_enforcement_record.""")),
)

conf.registerGlobalValue(
    Shild, "silenceLogPath",
    registry.String("data/silence_actions.jsonl", _(
        """Path to the JSONL log of real warn-tier silence actions Shild
        itself took (quiet or no-kick ban) -- see
        plugins/Shild/collector.py's build_silence_record and
        protection.warnSilenceEnabled above. Deliberately a SEPARATE file
        from enforcementLogPath -- a silence never removes anyone from
        the channel, and conflating the two would make "how many real
        kicks has Shild done" a filtered query instead of just a line
        count.""")),
)

conf.registerGlobalValue(
    Shild, "moderationLogPath",
    registry.String("data/observed_moderation.jsonl", _(
        """Path to the observed-moderation JSONL log: kicks/bans taken by
        OTHERS (real ops, other bots) in enabled channels. Read-only
        observation only -- Shild has no moderation capability and never
        writes to this log as a result of its own action, only as a
        result of watching someone else's.""")),
)

conf.registerGroup(Shild, "devin")
conf.registerGlobalValue(
    Shild.devin, "enabled",
    registry.Boolean(False, _(
        """Ask the Devin CLI for a second opinion on joins the classifier
        is unsure about, where the host checks found something or the ban
        rule is met. The answer is logged and relayed; it bans only if
        devin.banEnabled is on. Sends nick, ident, host, classifier scores
        and host-check results (no message text) to Devin's cloud
        service.""")),
)
conf.registerGlobalValue(
    Shild.devin, "banEnabled",
    registry.Boolean(False, _(
        """Armed: a Devin "ban" answer that also meets the ban rule
        (classifier says ban, DroneBL listing, or an IP score of 50+) is
        enforced like any Shild ban, behind the same kill switch,
        observe-only and op checks.""")),
)
conf.registerGlobalValue(
    Shild.devin, "model",
    registry.String("swe-2-flash-medium", _("""Devin model name.""")),
)
conf.registerGlobalValue(
    Shild.devin, "timeout",
    registry.PositiveFloat(60.0, _("""Devin run timeout, in seconds.""")),
)
conf.registerGlobalValue(
    Shild.devin, "maxPerHour",
    registry.PositiveInteger(20, _("""Most Devin runs in any hour.""")),
)
conf.registerGlobalValue(
    Shild.devin, "maxPerDay",
    registry.PositiveInteger(100, _("""Most Devin runs in any 24 hours.""")),
)
conf.registerGlobalValue(
    Shild.devin, "workDir",
    registry.String("devin_advisor", _(
        """Directory holding the lockdown config Devin runs with.""")),
)
conf.registerGlobalValue(
    Shild.devin, "logPath",
    registry.String("data/devin_advice.jsonl", _(
        """JSONL log of every Devin second opinion, including failures.""")),
)

conf.registerGroup(Shild, "report")
conf.registerGlobalValue(
    Shild.report, "dir",
    registry.String("runtime/daily_analysis", _(
        """Directory containing the daily shadow-data review reports
        written by scripts/daily_data_analysis.sh (2026-08-06, added when
        Ollama was turned off -- see ollama.enabled above -- as its
        replacement "second opinion" layer). Read by !shildreport and the
        new-report announcer below.""")),
)
conf.registerGlobalValue(
    Shild.report, "announce",
    registry.Boolean(True, _(
        """Whether to relay a short excerpt to each network's relayChannel
        when a new daily report appears. Same channel !shildstatus's
        "[shadow] would ..." lines already go to.""")),
)
conf.registerGlobalValue(
    Shild.report, "checkIntervalSecs",
    registry.PositiveInteger(600, _(
        """How often (seconds) to check report.dir for a new report to
        announce. The report itself only appears once a day (cron, see
        scripts/daily_data_analysis.sh) -- this just needs to be frequent
        enough to notice it same-morning, a cheap directory listing.""")),
)

# Network-specific: the relay channel differs per network (Libera uses
# ##relay, Undernet uses #relay), and a decision made on one network must
# never be announced on another.
conf.registerNetworkValue(
    Shild, "relayChannel",
    registry.String("", _(
        """Channel to relay 'would have acted' shadow decisions to. Must
        never be the monitored channel itself.""")),
)

# Per-channel, per-network opt-in — global admin only (opSettable=False).
# Shadow mode should never quietly start analyzing a channel an op
# enabled on a whim; it's a deliberate per-channel rollout decision.
conf.registerChannelValue(
    Shild, "enabled",
    registry.Boolean(False, _(
        """Whether Shild's shadow-mode analysis (observe + log only, never acts) is active in this channel.""")),
    opSettable=False,
)

# A busy channel's chat volume, not join volume, is what actually
# overloaded the Ollama worker queue (see worker.maxQueue's docstring
# above) -- joins are Phase 2's real threat surface (bans are
# join-triggered) and are naturally much lower-volume than chat, so this
# lets a channel keep join analysis while dropping the message flood.
# Default False (2026-08-02): message-level analysis is off everywhere
# the bot is enabled, not just on channels that already proved to
# overload -- newly-enabled channels (#location/#romania/#undernet, live
# via @config) inherit this default automatically, closing the same
# overload risk before it recurs rather than chasing it channel by
# channel. Opt a specific channel back into message analysis explicitly
# if it's ever actually needed.
conf.registerChannelValue(
    Shild, "messageAnalysis",
    registry.Boolean(False, _(
        """Whether Shild analyzes channel MESSAGES (in addition to joins,
        which are always analyzed when "enabled" is true). Off by default
        -- a busy channel's chat volume is what floods the Ollama worker
        queue; joins keep being analyzed regardless of this setting.""")),
    opSettable=False,
)

# ---------------------------------------------------------------------
# Phase 1.5: host evidence (DNSBL/IP reputation/cloak trust). All
# opSettable=False for the same reason as everything above -- a channel
# op should never be able to disable the evidence gate that's keeping
# ban decisions honest, or repoint a lookup at an arbitrary host (SSRF).
# ---------------------------------------------------------------------

conf.registerGroup(Shild, "evidence")
conf.registerGlobalValue(
    Shild.evidence, "enabled",
    registry.Boolean(True, _(
        """Whether to gather host evidence and apply the evidence gate to
        decisions (see shildml.evidence / shildml.fusion) -- mostly a
        downgrade gate on ban/warn, plus a narrow evidence-corroborated
        escalation path added 2026-08-09 (see CLAUDE.md). Turning this off
        reverts to raw classifier/Ollama decisions with no evidence
        corroboration -- only useful for A/B comparison via
        scripts/gate_report.py, never recommended for normal operation.""")),
)
conf.registerGlobalValue(
    Shild.evidence, "abuseipdbThreshold",
    registry.Integer(50, _(
        """AbuseIPDB confidence-of-abuse score (0-100) at or above which a
        host counts as corroborated bad.""")),
)
conf.registerGlobalValue(
    Shild.evidence, "ipqsThreshold",
    registry.Integer(85, _(
        """IPQualityScore fraud_score (0-100) at or above which a host
        counts as corroborated bad. Set above the "high risk" line (75)
        to stay clear of VPN-only hits, which are not themselves abuse.""")),
)
conf.registerGlobalValue(
    Shild.evidence, "scamalyticsThreshold",
    registry.Integer(75, _(
        """Scamalytics scamalytics_score (0-100) at or above which a host
        counts as corroborated bad -- independent of `is_blacklisted_external`,
        which always counts regardless of this threshold. 75 approximates
        Scamalytics' own "high"/"very high" risk tiers; tune once real
        corpus data exists to check against, same as abuseipdbThreshold/
        ipqsThreshold.""")),
)
conf.registerGlobalValue(
    Shild.evidence, "requireHardEvidenceForBan",
    registry.Boolean(True, _(
        """2026-08-10: when True (the default), a `ban` verdict must be
        corroborated by HARD evidence (a real DNSBL/IRCBL listing, a
        confirmed open proxy port, bogon source, or an AbuseIPDB/IPQS
        score over threshold) -- geo_proxy (ip-api's proxy/VPN/hosting
        flag) alone is capped to `warn`. A corpus review found 68% of
        evidence-corroborated escalations rested on geo_proxy alone,
        including a real ban of a legitimate ProtonVPN connection --
        geo_proxy flags a paid VPN/VPS subscriber identically to a known
        open relay, so it isn't sufficient evidence of abuse by itself.
        Safety valve only -- turning this False reverts to the pre-2026-
        08-10 behavior; not recommended. NOTE: unlike thresholds.* (which
        are re-read every event), this is captured once into
        EvidenceThresholds at plugin __init__ -- same as
        abuseipdbThreshold/ipqsThreshold above -- so a live @config change
        needs `@reload Shild` to take effect, not a full bot restart
        (this value lives in plugin.py, not shildml/).""")),
)
conf.registerGlobalValue(
    Shild.evidence, "scamalyticsExtreme",
    registry.Integer(80, _(
        """2026-08-14: higher bar than scamalyticsThreshold, used only by
        the "extreme-evidence" escalation sub-rule (see
        enableSecondaryBanEscalation below) -- lets a Scamalytics score
        this high promote a warn to ban even when the classifier's OWN
        ban-probability ranked below allow. Not confirmed against
        Scamalytics' exact tier boundaries (undocumented); chosen from a
        real case (batis610, 82/100, 2026-08-14).""")),
)
conf.registerGlobalValue(
    Shild.evidence, "abuseipdbExtreme",
    registry.Integer(90, _(
        """Same as scamalyticsExtreme but for AbuseIPDB's abuse-confidence
        score.""")),
)
conf.registerGlobalValue(
    Shild.evidence, "ipqsExtreme",
    registry.Integer(95, _(
        """Same as scamalyticsExtreme but for IPQualityScore's fraud_score.""")),
)
conf.registerGlobalValue(
    Shild.evidence, "enableSecondaryBanEscalation",
    registry.Boolean(True, _(
        """2026-08-14: safety valve for BOTH new secondary escalation
        sub-rules in shildml.fusion._apply_escalation -- the
        secondary-rank floor (thresholds.classifierBanSecondaryFloor) and
        the extreme-evidence override (scamalyticsExtreme/
        abuseipdbExtreme/ipqsExtreme, or 2+ independent hard signals
        agreeing). Independent of requireHardEvidenceForBan above, which
        only governs the older hard/soft cap. Set False to revert to the
        pre-2026-08-14 behavior where evidence can only ever confirm the
        classifier's own TOP-ranked action. Same @reload-not-restart
        caveat as requireHardEvidenceForBan -- captured once at plugin
        __init__.""")),
)

conf.registerGroup(Shild, "dnsbl")
conf.registerGlobalValue(
    Shild.dnsbl, "timeout",
    registry.PositiveFloat(2.0, _(
        """DNS lookup timeout in seconds for DNSBL/DroneBL/bogon/Tor-exit/
        IRCBL checks -- all 5 zones are queried concurrently
        (asyncio.gather in reputation.py's _dnsbl), so ONE slow zone stalls
        the whole Tier 1 stage for this long regardless of how fast the
        others answer. Lowered from 5.0 on 2026-08-16 after live RFC5782
        timing on rbl.ircbl.org showed real, repeated multi-second
        round trips (observed 0.6-4.9s across 3 consecutive queries) --
        the exact same DroneBL-latency pattern already root-caused via a
        corpus scan (see CLAUDE.md's "DroneBL timeout" section), just
        never actually landed in this file despite being documented as
        applied. A missed check on a slow round-trip just removes one of
        several corroborating signals (fail-open, same as every other
        optional/timeout-prone check here) rather than blocking the whole
        decision.""")),
)
conf.registerGlobalValue(
    Shild.dnsbl, "cacheTtl",
    registry.PositiveInteger(21600, _(
        """How long (seconds) to cache a DNSBL/DroneBL/bogon/Tor-exit
        result per IP. Default 6h.""")),
)
conf.registerGlobalValue(
    Shild.dnsbl, "staggerMs",
    registry.NonNegativeInteger(250, _(
        """Delay (milliseconds) between LAUNCHING each successive DNSBL
        zone query (dronebl/spamcop/bogon/torexit) in the same Tier 1
        check, instead of firing all 4 in one asyncio.gather burst at the
        same instant. Added 2026-08-21: a corpus scan (11,037 events since
        the 2026-08-16 dnsbl.timeout fix) found all 4 zones still failing
        TOGETHER in 10.6% of events, median lookup_ms ~3.0s -- higher than
        dnsbl.timeout itself, meaning the timeout bound the worst case but
        never fixed the correlated failures. A live concurrent test the
        same day reproduced 3 zones landing at the exact same millisecond,
        while the SAME zones queried one at a time answered independently
        (some fast, some slow) -- pointing at local resolver-side queueing
        of simultaneous queries from this box (systemd-resolved's stub at
        127.0.0.53) rather than the remote zones themselves being down.
        Staggering each zone's actual query start spreads them across
        separate resolver transactions instead of one burst. Costs up to
        3x this value in added worst-case Tier 1 latency if every zone
        still times out (~750ms at the default) -- bounded and small next
        to the multi-second cost of a correlated failure. Set to 0 to
        restore the old fire-all-at-once behavior. Read fresh into
        ReputationConfig at plugin __init__, same as dnsbl.timeout -- a
        live @config change needs @reload Shild, not just a registry
        set.""")),
)
conf.registerGlobalValue(
    Shild.dnsbl, "ircblEnabled",
    registry.Boolean(False, _(
        """Whether rbl.ircbl.org is included in the automatic, LIVE
        evidence gather (join/message evaluation). Default False as of
        2026-08-16, by deliberate user decision, for two independent
        reasons: (1) live concurrent timing showed rbl.ircbl.org is
        consistently the slowest of the 5 DNSBL zones (2-5.5s even
        queried alone) and the one that drags the other 4 down with it
        when fired together via asyncio.gather -- see CLAUDE.md's DNSBL
        section for the measured batching effect; (2) Undernet -- this
        deployment's own busiest network -- already uses IRCBL as X's own
        g-line source, so a live ban off the same signal is often pure
        duplication of enforcement Undernet's own services already do.
        Does NOT remove IRCBL entirely: it's still queried on a manual
        !shildcheck/!shcheck lookup regardless of this setting (see
        reputation.py's gather()'s include_ircbl param) -- an operator
        explicitly investigating a host benefits from every signal, and a
        manual check carries no live-enforcement risk or latency
        pressure.""")),
)

conf.registerGroup(Shild, "ipapi")
conf.registerGlobalValue(
    Shild.ipapi, "timeout",
    registry.PositiveFloat(8.0, _("""HTTP timeout in seconds for ip-api.com geo/proxy lookups.""")),
)
conf.registerGlobalValue(
    Shild.ipapi, "cacheTtl",
    registry.PositiveInteger(86400, _(
        """How long (seconds) to cache an ip-api.com result per IP. Default 24h.""")),
)
conf.registerGlobalValue(
    Shild.ipapi, "rateLimitPerMinute",
    registry.PositiveInteger(45, _(
        """ip-api.com's free-tier rate limit (requests/minute) -- verified
        2026-08-02. Do not raise this unless upgrading to a paid plan.""")),
)

conf.registerGroup(Shild, "abuseipdb")
conf.registerGlobalValue(
    Shild.abuseipdb, "enabled",
    registry.Boolean(True, _(
        """Whether to call AbuseIPDB as a Tier 2 reputation check (only
        when Tier 1 hasn't already corroborated a ban/warn). Requires an
        API key in the local secrets file -- see "secretsPath" below and
        docs/DOCUMENTATION.md. Silently skipped (not an error) if no key
        is configured.""")),
)
conf.registerGlobalValue(
    Shild.abuseipdb, "dailyLimit",
    registry.PositiveInteger(1000, _("""AbuseIPDB's free-tier daily lookup limit.""")),
)

conf.registerGroup(Shild, "ipqs")
conf.registerGlobalValue(
    Shild.ipqs, "enabled",
    registry.Boolean(False, _(
        """Whether to call IPQualityScore as a Tier 2 reputation check.
        Ships OFF: the account configured during Phase 1.5 bring-up had 0
        remaining free-tier credits (verified 2026-08-02) -- see
        docs/DOCUMENTATION.md. Flip on once credits are available AND a
        key is present in the local secrets file.""")),
)
conf.registerGlobalValue(
    Shild.ipqs, "lifetimeLimit",
    registry.PositiveInteger(1000, _(
        """IPQualityScore's free-tier lookup allowance -- lifetime, not
        daily, per their pricing model.""")),
)

conf.registerGroup(Shild, "scamalytics")
conf.registerGlobalValue(
    Shild.scamalytics, "enabled",
    registry.Boolean(True, _(
        """Whether to call Scamalytics as a second Tier 2 reputation check
        alongside IPQS. Added 2026-08-10 as a genuinely different
        provider/account, not a fallback for IPQS's dead key (see
        CLAUDE.md). Defaults True (same convention as AbuseIPDB, not
        IPQS -- real, verified-working credentials exist for this
        deployment) but needs both "scamalytics_username" and
        "scamalytics_key" in the local secrets file to actually do
        anything; silently skipped (not an error) if either is missing,
        so this is still safe on a fresh deploy with no secrets file.""")),
)
conf.registerGlobalValue(
    Shild.scamalytics, "dailyLimit",
    registry.PositiveInteger(161, _(
        """Scamalytics' free tier is 5,000 credits/MONTH, not daily, and
        unused credits do not roll over -- BudgetManager only supports
        daily/lifetime windows, so this is a daily approximation of that
        cap rather than an exact monthly one. 161/day is the tightest
        daily rate that still guarantees the monthly total never exceeds
        5,000 even in a worst-case 31-day month (161*31=4,991); raised
        2026-08-15 from the earlier, more conservative 150/day (4,500/mo)
        once real usage showed 150 was being hit well before end of day.
        Raise further only alongside a paid plan.""")),
)
conf.registerGlobalValue(
    Shild.scamalytics, "dailyLimit2",
    registry.PositiveInteger(161, _(
        """Same budget shape as scamalytics.dailyLimit, but for the OPTIONAL
        second Scamalytics account (scamalytics_username2/scamalytics_key2
        in the local secrets file) ReputationGatherer falls back to once
        the primary account's own daily budget is exhausted -- see
        reputation.py's module docstring. Two independent free-tier
        accounts each get their own 5,000/month allowance, so this defaults
        to the same 161/day approximation as the primary (see its
        docstring for the exact math). Meaningless (never consulted) if no
        second account is configured; this is the counter for it, not a
        toggle.""")),
)
conf.registerGlobalValue(
    Shild.scamalytics, "tieringEnabled",
    registry.Boolean(True, _(
        """Whether the Scamalytics Tier 2 call is TIERED on AbuseIPDB's
        own result (2026-08-16), rather than always firing alongside
        AbuseIPDB/IPQS on every event. Real budget pressure motivated
        this: both Scamalytics accounts combined (322/day) were observed
        exhausted by mid-afternoon on a real traffic day while AbuseIPDB
        (1000/day) still had headroom. When True, Scamalytics only runs
        when AbuseIPDB's score falls in the [tierMinAbuseipdbScore,
        tierMaxAbuseipdbScore) band -- genuinely ambiguous, where a
        second opinion is actually useful -- rather than on a score
        AbuseIPDB alone already called clean or already-corroborating.
        Set False to go back to always calling both, if this tradeoff
        (fewer Scamalytics-confirmed escalations on already-flagged
        hosts, in exchange for the budget lasting the whole day) turns
        out to be the wrong one. See reputation.py's module docstring
        for the full reasoning, including why a tiered-out skip is
        deliberately never recorded in checks_failed.""")),
)
conf.registerGlobalValue(
    Shild.scamalytics, "tierMinAbuseipdbScore",
    registry.NonNegativeInteger(5, _(
        """Only meaningful when scamalytics.tieringEnabled is True. An
        AbuseIPDB score BELOW this is treated as clean enough that a
        Scamalytics second opinion is skipped.""")),
)
conf.registerGlobalValue(
    Shild.scamalytics, "tierMaxAbuseipdbScore",
    registry.NonNegativeInteger(50, _(
        """Only meaningful when scamalytics.tieringEnabled is True. An
        AbuseIPDB score AT OR ABOVE this already gives AbuseIPDB's own
        hard-corroborating signal (see evidence.py's
        hard_corroborates_bad()) on its own, so Scamalytics is skipped
        rather than spent confirming the same conclusion a second way.
        Deliberately well below evidence.abuseipdbExtreme's default (90)
        -- this threshold is about "is a second opinion worth the
        budget", not about "is this extreme enough to escalate", a
        materially different question answered elsewhere.""")),
)

conf.registerGlobalValue(
    Shild, "secretsPath",
    registry.String("secrets.json", _(
        """Path to a local, gitignored JSON file holding API keys
        (keys: abuseipdb_key, ipqs_key, scamalytics_username,
        scamalytics_key, and the OPTIONAL fallback pair
        scamalytics_username2/scamalytics_key2 -- see reputation.py's
        module docstring for when the fallback account is used -- plus
        the OPTIONAL telegram_bot_token/telegram_chat_id pair for the
        F17 Telegram alerts),
        resolved relative to the bot's own
        working directory (runtime/) -- NOT the repo root, so this must be
        "secrets.json", not "runtime/secrets.json" (that was a real bug,
        fixed 2026-08-02: it silently never loaded, since the wrong
        relative path resolved to a nonexistent runtime/runtime/secrets.json;
        fails open/looks like "no key configured" rather than erroring, so
        it went unnoticed -- AbuseIPDB/IPQS Tier 2 checks likely never
        actually had a key in production until this fix). Environment
        variables SHILD_ABUSEIPDB_KEY / SHILD_IPQS_KEY / SHILD_SCAMALYTICS_USERNAME /
        SHILD_SCAMALYTICS_KEY / SHILD_SCAMALYTICS_USERNAME2 / SHILD_SCAMALYTICS_KEY2
        take precedence over the file. The key VALUES
        are deliberately never a registry value: an admin's @config dump
        must never be able to leak these -- only
        this path string is.""")),
)

conf.registerGroup(Shild, "geoip")
conf.registerGlobalValue(
    Shild.geoip, "enabled",
    registry.Boolean(True, _(
        """Whether to resolve a host's country from a local, offline MMDB
        file (plugins/Shild/geoip.py, DB-IP City Lite, CC BY 4.0) instead
        of relying solely on ip-api.com's countryCode -- added 2026-08-15.
        Does NOT replace ip-api.com itself: proxy/hosting/ASN/ISP have no
        free local equivalent, so that call still happens every time. This
        only changes where "country" comes from -- local first (no
        network, no budget, works even when ip-api is down/rate-limited),
        falling back to ip-api's own countryCode if the local database is
        missing (e.g. scripts/update_geoip_db.py hasn't been run yet) or
        has no entry for that IP. Silently skipped (not an error) if
        "geoip.dbPath" doesn't exist -- same fail-open convention as every
        other optional evidence source in this codebase.""")),
)
conf.registerGlobalValue(
    Shild.geoip, "dbPath",
    registry.String("geoip/dbip-city-lite.mmdb", _(
        """Path to the local MMDB file used for offline country lookups --
        see scripts/update_geoip_db.py to download/refresh it. Resolved
        relative to the bot's own working directory (runtime/), same
        convention as budgetPath/secretsPath below -- do NOT prefix with
        "runtime/" (see their docstrings for the double-"runtime/" bug
        this exact mistake caused before).""")),
)

conf.registerGroup(Shild, "blocklist")
conf.registerGlobalValue(
    Shild.blocklist, "enabled",
    registry.Boolean(True, _(
        """Whether to check a host's resolved IP against locally-downloaded
        FireHOL community IP blocklists (plugins/Shild/blocklist.py) --
        added 2026-08-15. A REAL hard evidence signal (unlike the geoip.*
        group above, which is descriptive only) -- open-proxy and botnet
        C&C membership are treated the same as a DNSBL hit
        (hard_corroborates_bad() in shildml/evidence.py). Free, no key, no
        rate limit, entirely offline once downloaded. Silently skipped
        (not an error) if "blocklist.dir" has no list files yet -- see
        scripts/update_blocklists.py.""")),
)
conf.registerGlobalValue(
    Shild.blocklist, "dir",
    registry.String("blocklists", _(
        """Directory containing the downloaded blocklist files (one
        "<name>.txt" per entry in "blocklist.lists") -- see
        scripts/update_blocklists.py. Resolved relative to the bot's own
        working directory (runtime/), same convention as geoip.dbPath
        above -- do NOT prefix with "runtime/".""")),
)
conf.registerGlobalValue(
    Shild.blocklist, "lists",
    registry.SpaceSeparatedListOfStrings(
        ["socks_proxy_30d", "sslproxies_30d", "cybercrime", "feodo_badips"], _(
        """Which curated FireHOL lists to actually check (by name -- must
        match a "<name>.txt" file in "blocklist.dir", written by
        scripts/update_blocklists.py's own LISTS tuple). Deliberately a
        small, specific set of low-cardinality sources, not one of
        FireHOL's giant multi-million-IP composite aggregates -- see that
        script's module docstring for why.""")),
)

conf.registerGlobalValue(
    Shild, "budgetPath",
    registry.String("budget.json", _(
        """Path to the persisted daily/lifetime lookup-budget counters for
        keyed reputation providers -- survives a bot restart so a quota
        can't be silently reset by one. Resolved relative to the bot's own
        working directory (runtime/), same as secretsPath below -- found
        2026-08-10 defaulting to "runtime/budget.json" (the identical
        mistake secretsPath already had fixed), which silently wrote real
        budget counters into a nested runtime/runtime/budget.json instead.
        Fixed at the source; the live conf value still needs a one-time
        manual correction (not a full regen) plus moving the existing
        file up a level to avoid losing accumulated counters -- see
        CLAUDE.md.""")),
)

conf.registerGroup(Shild, "proxyscan")
conf.registerGlobalValue(
    Shild.proxyscan, "enabled",
    registry.Boolean(True, _(
        """Whether to actively probe a joining host's IP for open proxy
        ports (Tier 3 evidence). Enabled 2026-08-06 per user decision --
        see plugins/Shild/proxyscan.py's module docstring: this actively
        connects to a third party's machine (qualitatively different from
        every other check here) and is largely redundant on a network,
        like Libera, that already runs its own connect-time proxy scan,
        but useful on Undernet which has no equivalent.""")),
)
conf.registerGlobalValue(
    Shild.proxyscan, "connectTimeout",
    registry.PositiveFloat(2.0, _("""Per-port connect timeout in seconds.""")),
)
conf.registerGlobalValue(
    Shild.proxyscan, "overallTimeout",
    registry.PositiveFloat(6.0, _(
        """Hard deadline in seconds for the whole port scan, regardless of
        how many ports are configured -- a flood of joins must never pile
        up slow scans.""")),
)

# ---------------------------------------------------------------------
# Phase 2: Protection Mode. Real enforcement (kick+ban), gated by actually
# holding op in the channel (see plugins/Shild/enforcement.py::is_opped)
# AND this kill switch. Shadow-mode logging/relay above is completely
# unaffected by any of this -- it keeps running unconditionally in every
# enabled channel regardless of op status or the kill switch.
# ---------------------------------------------------------------------

conf.registerGroup(Shild, "protection")
conf.registerGlobalValue(
    Shild.protection, "killSwitch",
    registry.Boolean(True, _(
        """Global override: when True (the default), Shild NEVER takes a
        real enforcement action anywhere, regardless of op status. Must
        be deliberately set False before any real kick/ban can ever
        happen -- this is what keeps a fresh deploy safe even if the bot
        already holds op somewhere at startup. Shadow-mode logging/relay
        is entirely unaffected either way; this only gates
        plugins/Shild/enforcement.py.""")),
)
conf.registerGlobalValue(
    Shild.protection, "listedHostBan",
    registry.Boolean(False, _(
        """Also ban a join the classifier would let in when DroneBL lists
        the host or a reputation score is 50 or more. Trusted cloaks,
        services accounts and ignored hosts are never banned by it, and the
        kill switch, observe-only and op checks still apply.""")),
)
conf.registerGlobalValue(
    Shild.protection, "observeOnlyChannels",
    registry.SpaceSeparatedListOfStrings([], _(
        """Channels, written network/#channel, where Shild analyses, logs
        and relays but never bans or silences, whatever the kill switch
        says. A global list so it cannot be dropped from the config the way
        an unread per-channel value can.""")),
)
conf.registerGlobalValue(
    Shild.protection, "banDurationSecs",
    registry.PositiveInteger(3600, _(
        """How long (seconds) a real ban set by Shild lasts before being
        automatically lifted. Matches the old Eggdrop ban_duration
        default of 60 minutes.""")),
)
conf.registerGlobalValue(
    Shild.protection, "warnSilenceEnabled",
    registry.Boolean(False, _(
        """2026-09-04: separate arm switch for turning a `warn` verdict
        into a REAL but LESSER enforcement action -- a channel quiet (on
        a network whose ircd supports the +q "quiet" list mode, e.g.
        Libera's solanum) or a plain ban with NO kick (the fallback where
        it doesn't, e.g. Undernet's ircu -- see silence.quietCapable),
        rather than the full kick+ban `ban` verdicts get once
        killSwitch above is off. Independent of killSwitch on purpose --
        an operator may want real bans armed without warn-tier silencing,
        or vice versa; both still separately require real op in the
        channel (enforcement.is_opped()) -- there is no X-routed fallback
        for this yet, since UndernetX's own X-routed machinery
        (plugins/UndernetX/xprobe.py) only covers ban/kick, not arbitrary
        channel modes. Motivated by a real complaint: a registered/
        SpamGuard-exempt user flooding a channel it was allowed to be in,
        where a `warn`-tier read previously had no real lever at all.
        Ships False -- same "real enforcement never arms itself"
        convention as killSwitch/xFallbackEnabled elsewhere in this
        deployment. See plugins/Shild/silence.py for the full design.""")),
)
conf.registerGlobalValue(
    Shild, "pendingUnbansPath",
    registry.String("data/shild_pending_unbans.json", _(
        """File holding the temporary bans whose unban is still due, so
        they are lifted even after a restart. Relative to the bot's working
        directory (runtime/).""")),
)
conf.registerGlobalValue(
    Shild, "humanReviewsPath",
    registry.String("data/human_reviews.jsonl", _(
        """Where shildreview verdicts are appended (JSONL).""")),
)
conf.registerGlobalValue(
    Shild, "banIdsPath",
    registry.String("shild_ban_ids.json", _(
        """Path to the persisted, ever-incrementing counter that assigns
        each real ban its own permanent [ID: N], shown in the kick
        message -- see plugins/Shild/ban_ids.py. Resolved relative to
        the bot's own working directory (runtime/), same as budgetPath
        -- do NOT prefix with "runtime/" (see budgetPath's own docstring
        for the double-"runtime/" bug this exact mistake caused
        there).""")),
)

# ---------------------------------------------------------------------
# 2026-09-04: warn-tier silence (see protection.warnSilenceEnabled above
# and plugins/Shild/silence.py). Global/network values, same as
# protection.* above -- there is no channel-op-settable value in this
# group at all, so a channel op can never arm real enforcement or
# repoint which ircds are treated as quiet-capable.
# ---------------------------------------------------------------------

conf.registerGroup(Shild, "silence")
conf.registerNetworkValue(
    Shild.silence, "quietCapable",
    registry.Boolean(False, _(
        """Whether THIS network's ircd supports the +q "quiet" channel
        list mode (silences an already-present user without removing
        them) -- Libera's solanum/charybdis-family ircd does; Undernet's
        ircu does NOT. When False for a network (the default -- an
        unconfigured network is assumed NOT quiet-capable, fail-safe),
        warn-tier silencing (protection.warnSilenceEnabled) falls back to
        a plain +b ban with NO kick instead -- this does NOT immediately
        silence an already-present talking user on that network (a ban
        only blocks a FUTURE (re)join), a known, accepted asymmetry
        versus +q, not a bug; it still stops the SAME connection from
        simply reconnecting past the warning. Not live-verified against
        either network's real ircd as of 2026-09-04 -- same "confirm
        before really relying on it" caveat as UndernetX's own
        xprobe.py. Set True per network via `@config network <network>
        plugins.Shild.silence.quietCapable True` once confirmed.""")),
)
conf.registerGlobalValue(
    Shild.silence, "durationSecs",
    registry.PositiveInteger(86400, _(
        """How long (seconds) a real warn-tier silence (quiet or
        no-kick ban, see protection.warnSilenceEnabled) lasts before
        being automatically lifted if the user never verifies. Default
        24h -- longer than protection.banDurationSecs (1h) since this is
        a deliberately milder action with its own, faster way out (a
        correct `verify <code>` PM lifts it immediately -- see
        plugin.py's `verify` command).""")),
)
conf.registerGlobalValue(
    Shild.silence, "storePath",
    registry.String("shild_silences.json", _(
        """Path to the persisted state for currently-active warn-tier
        silences (host, mask, mode used, verify code, expiry) -- see
        plugins/Shild/silence.py. Resolved relative to the bot's own
        working directory (runtime/), same convention as banIdsPath --
        do NOT prefix with "runtime/".""")),
)
conf.registerGlobalValue(
    Shild.silence, "checkIntervalSecs",
    registry.PositiveInteger(300, _(
        """How often (seconds) the periodic sweep checks for expired
        warn-tier silences to actually lift -- a cheap in-memory scan of
        however many are currently tracked, same shape as SpamGuard's
        own hostBanPruneIntervalSecs.""")),
)

# ---------------------------------------------------------------------
# Telegram alerts (2026-12-05, ISA F17). The bot token and chat id are
# NEVER registry values -- they live in the same gitignored secrets file
# as the reputation keys (secretsPath above), under
# telegram_bot_token/telegram_chat_id. Everything here is global-admin
# only for the same reason as the rest of this file.
# ---------------------------------------------------------------------

conf.registerGroup(Shild, "telegram")
conf.registerGlobalValue(
    Shild.telegram, "enabled",
    registry.Boolean(False, _(
        """Whether to send a Telegram message with Right/Wrong buttons
        for each doubtful join the bot let in (the classifier says warn
        or ban, or the address looks like a proxy or hosting -- never a
        trusted cloak, services account or ignored host). A button press
        only records a human-review verdict; it never bans, silences or
        ignores anyone. Needs telegram_bot_token and telegram_chat_id in
        the secrets file -- read once at plugin load, so flipping this
        needs @reload Shild to take effect.""")),
)
conf.registerGlobalValue(
    Shild.telegram, "maxPerHour",
    registry.PositiveInteger(20, _(
        """Most Telegram alerts sent in any rolling hour -- a raid of
        doubtful joins must never turn into a Telegram flood.""")),
)
conf.registerGlobalValue(
    Shild.telegram, "pendingPath",
    registry.String("data/telegram_pending.json", _(
        """Where unanswered Telegram alerts are kept across restarts.""")),
)
