"""Pure tests for plugins/SpamGuard/termpreview.py."""
import datetime

from plugins.SpamGuard import termpreview

TODAY = datetime.date(2026, 12, 4)

JOIN = "2026-12-03T10:00:00  *** spammer <spammer!~bot@203.0.113.9> has joined #chan"
MSG_SPAM = "2026-12-03T10:00:05  <spammer> Hi Guys! It's Madeleine Czura! call me"
MSG_OK = "2026-12-03T10:01:00  <alice> hello everyone"
MODE = "2026-12-03T10:02:00  *** getafix sets mode: +o shild"


def _write(root, net, chan, day, lines):
    d = root / net / chan
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{chan}.{day}.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_parse_line_join_message_and_noise():
    j = termpreview.parse_line(JOIN)
    assert (j.kind, j.nick, j.ident, j.host) == ("join", "spammer", "~bot", "203.0.113.9")
    m = termpreview.parse_line(MSG_SPAM)
    assert (m.kind, m.nick) == ("msg", "spammer") and "Czura" in m.text
    assert termpreview.parse_line(MODE) is None
    assert termpreview.parse_line("garbage") is None


def test_word_term_counts_matches_people_and_samples(tmp_path):
    _write(tmp_path, "libera", "#chan", "2026-12-03", [JOIN, MSG_SPAM, MSG_OK, MODE])
    r = termpreview.preview("word", "czura", tmp_path, days=7, today=TODAY)
    assert r.supported and r.matches == 1 and r.people == 1
    assert r.samples[0]["nick"] == "spammer" and r.samples[0]["network"] == "libera"
    assert r.files == 1


def test_days_window_excludes_old_logs(tmp_path):
    _write(tmp_path, "libera", "#chan", "2026-11-01", [MSG_SPAM])
    r = termpreview.preview("word", "czura", tmp_path, days=7, today=TODAY)
    assert r.matches == 0 and r.files == 0


def test_ident_and_host_matching_use_join_lines_only(tmp_path):
    _write(tmp_path, "libera", "#chan", "2026-12-03", [JOIN, MSG_SPAM])
    assert termpreview.preview("ident", "~bot", tmp_path, today=TODAY).matches == 1
    black = termpreview.preview("black", "203.0.113.9", tmp_path, today=TODAY)
    assert black.matches == 1 and black.samples[0]["field"] == "host"
    # message lines carry no host, so a host term cannot match them
    assert termpreview.preview("black", "203.0.113", tmp_path, today=TODAY).matches == 1


def test_nick_term_matches_joins_and_messages(tmp_path):
    _write(tmp_path, "libera", "#chan", "2026-12-03", [JOIN, MSG_SPAM, MSG_OK])
    r = termpreview.preview("nick", "spammer", tmp_path, today=TODAY)
    assert r.matches == 2 and r.people == 1


def test_pattern_term_and_bad_patterns(tmp_path):
    _write(tmp_path, "libera", "#chan", "2026-12-03", [MSG_SPAM, MSG_OK])
    assert termpreview.preview("pattern", r"madel\w+ czura", tmp_path, today=TODAY).matches == 1
    bad = termpreview.preview("pattern", "([", tmp_path, today=TODAY)
    assert not bad.supported and "valid" in bad.note
    evil = termpreview.preview("pattern", "(a+)+", tmp_path, today=TODAY)
    assert not evil.supported and "hang" in evil.note


def test_realname_and_empty_are_not_previewable(tmp_path):
    r = termpreview.preview("realname", "x", tmp_path, today=TODAY)
    assert not r.supported and "realname" in r.note.lower()
    assert not termpreview.preview("word", "  ", tmp_path, today=TODAY).supported


def test_line_cap_marks_truncated(tmp_path):
    _write(tmp_path, "libera", "#chan", "2026-12-03", [MSG_OK] * 50)
    r = termpreview.preview("word", "zzz", tmp_path, today=TODAY, max_lines=10)
    assert r.truncated


def test_missing_root_is_empty_not_an_error(tmp_path):
    r = termpreview.preview("word", "x", tmp_path / "nope", today=TODAY)
    assert r.supported and r.matches == 0 and r.files == 0


def test_samples_are_limited(tmp_path):
    _write(tmp_path, "libera", "#chan", "2026-12-03", [MSG_SPAM] * 30)
    r = termpreview.preview("word", "czura", tmp_path, today=TODAY, limit=5)
    assert r.matches == 30 and len(r.samples) == 5
