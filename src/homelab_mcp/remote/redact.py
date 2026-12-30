# Runs ON the remote host, sent ahead of every helper by homelab_mcp.common.run_remote (3.9, stdlib only).
# One set of rules for every tool that returns log text.
import re

SECRET = [
    # A private key on one line, before the KEY=value rule can split it at the first space
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
     "[REDACTED-PRIVATE-KEY]"),
    # scheme://user:password@host. Runs to the last @, as passwords are often left unescaped, but
    # http://host:port/path is not a password. The lengths are capped so a hostile line can't stall the scan.
    (re.compile(r"(?!(?:(?<=http)|(?<=https)|(?<=ws)|(?<=wss))://[^\s/:@]+:\d{1,5}[/?#])"
                r"(://[^\s/:\[]{0,256}:)[^\s\"<>]{1,2048}@"), r"\1[REDACTED]@"),
    # Cookie / Set-Cookie / cookies: the whole quoted value, or the rest of the line. The name can be quoted,
    # escaped (JSON inside JSON) or the first half of a ('cookie', 'value') pair
    (re.compile(r"(?i)(cookies?(?:\\*[\"']?\s*[=:]|\\*[\"']\s*,)\s*)(\\*[\"']?)"
                r"(?:(?<=\")(?:\\.|[^\"\\])*|(?<=')(?:\\.|[^'\\])*|.+)"),
     r"\1\2[REDACTED]"),
    # KEY=value / key: value. Matches the end of the name, so WEBHOOK_TOKEN and DISCORD_BOT_TOKEN count too
    # (matching the whole name made long lines take quadratic time);
    # also quoted keys as in JSON / Python dict reprs: {"token": "x"}, 'password': 'y'
    (re.compile(r"(?i)(token|passw(?:or)?d|secret|api[_-]?key)([\"']?\s*[=:]\s*)([\"']?)"
                r"(?:(?<=\")[^\"]*|(?<=')[^']*|[^\s\"',}]+)"),
     r"\1\2\3[REDACTED]"),
    # Authorization: Bearer xyz / Bot xyz / Basic xyz, and bare "Bearer xyz"
    (re.compile(r"(?i)\b(authorization|bearer)\b([\"']?(?:\s*[=:])?\s*[\"']?)(?:(?:bearer|bot|basic)\s+)?[^\s\"',}]+"),
     r"\1\2[REDACTED]"),
    # PRIVATE_KEY / access_key. Runs after the rules above, or `access_key: Bearer xyz` would only lose "Bearer"
    (re.compile(r"(?i)((?:private|access)[_-]?key\\*[\"']?\s*[=:]\s*)(\\*[\"']?)"
                r"(?:(?<=\")[^\"]*|(?<=')[^']*|[^\s\"',}]+)"),
     r"\1\2[REDACTED]"),
    (re.compile(r"[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,40}"), "[REDACTED-DISCORD-TOKEN]"),
    (re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}"), "[REDACTED-KEY]"),
    # GitHub tokens and AWS access key IDs
    (re.compile(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_.-]{20,}"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED-AWS-KEY-ID]"),
]


# Colour codes would otherwise sit between a name and its value: ESC[36mtoken ESC[0m=abc
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\^_])")
KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----")
KEY_END = re.compile(r"-----END [A-Z ]{0,40}PRIVATE KEY-----")
# A full line of a key's body, for a log excerpt that starts in the middle of one. Hashes are hex, so they don't match.
KEY_BODY = re.compile(r"(?:^|\s)(?=\S*[A-Z])(?=\S*[a-z])(?=\S*[0-9+/])[A-Za-z0-9+/]{64,76}={0,2}\s*$")
KEY_LAST = re.compile(r"(?:^|\s)[A-Za-z0-9+/]{1,76}={0,2}\s*$")
HIDDEN = "[REDACTED-PRIVATE-KEY]"


def redact(text):
    text = ANSI.sub("", text)
    for pat, rep in SECRET:
        text = pat.sub(rep, text)
    return text


def redact_lines(lines):
    """redact() for consecutive log lines, which also hides private keys spread over several of them."""
    out, inside = [], 0
    for raw in lines:
        line = ANSI.sub("", raw)
        if KEY_END.search(line) and not KEY_BEGIN.search(line):
            if not inside and out and KEY_LAST.search(out[-1]):
                out[-1] = HIDDEN  # the excerpt starts inside a key: its short last line
            out.append(HIDDEN)
            inside = 0
        elif inside or KEY_BODY.search(line):
            out.append(HIDDEN)
            inside = max(0, inside - 1)
        else:
            out.append(redact(line))
            begin = KEY_BEGIN.search(line)
            inside = 200 if begin and not KEY_END.search(line, begin.end()) else 0  # a limit, in case it never ends
    return out
