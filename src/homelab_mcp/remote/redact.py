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
    (re.compile(r"(?i)\b(authorization|bearer)\b([\"']?(?:\s*[=:])?\s*[\"']?)(?:(?:bearer|bot|basic|token|digest|negotiate|apikey)\s+)?[^\s\"',}]+"),
     r"\1\2[REDACTED]"),
    # PRIVATE_KEY / access_key. Runs after the rules above, or `access_key: Bearer xyz` would only lose "Bearer"
    (re.compile(r"(?i)((?:private|access)[_-]?key\\*[\"']?\s*[=:]\s*)(\\*[\"']?)"
                r"(?:(?<=\")[^\"]*|(?<=')[^']*|[^\s\"',}]+)"),
     r"\1\2[REDACTED]"),
    (re.compile(r"[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,40}"), "[REDACTED-DISCORD-TOKEN]"),
    (re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}"), "[REDACTED-KEY]"),
    # --password hunter2 on a logged command line
    (re.compile(r"(?i)(\s--?(?:[a-z]+-)?(?:password|passwd|token|secret|api-?key)\s+)(?!-)[^\s\"']+"), r"\1[REDACTED]"),
    # JSON web tokens and Slack tokens. Tokens can be glued to a word (session-eyJ...), so this starts at the word, not at eyJ:
    # starting at every eyJ would take quadratic time on a hostile line.
    (re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*eyJ[A-Za-z0-9_-]{12})"
                r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "[REDACTED-JWT]"),
    (re.compile(r"\bxox[a-z]-[A-Za-z0-9-]{10,}"), "[REDACTED-SLACK-TOKEN]"),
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
# After a BEGIN line only: a body line of any width, a header, or a blank. Anything else means the key is over, so
# someone who writes BEGIN into a log can't hide the lines that follow.
KEY_MORE = re.compile(r"(?:^|\s)[A-Za-z0-9+/]{32,76}={0,2}\s*$|(?:Proc-Type|DEK-Info): |^\s*$")
KEY_LAST = re.compile(r"(?:^|\s)[A-Za-z0-9+/]{1,76}={0,2}\s*$")
KEY_LAST_ALONE = re.compile(r"^\s*[A-Za-z0-9+/]{4,76}={0,2}\s*$")
HIDDEN = "[REDACTED-PRIVATE-KEY]"


def redact(text):
    text = ANSI.sub("", text)
    for pat, rep in SECRET:
        text = pat.sub(rep, text)
    return text


def redact_lines(lines):
    """redact() for consecutive log lines, which also hides private keys spread over several of them."""
    out, inside = [], False
    for raw in lines:
        line = ANSI.sub("", raw)
        begin = KEY_BEGIN.search(line)
        if KEY_END.search(line) and not begin:
            # The line before END is the key's short last one, if it follows a hidden line or stands alone
            if out and (KEY_LAST_ALONE.search(out[-1]) or (out[-2:-1] == [HIDDEN] and KEY_LAST.search(out[-1]))):
                out[-1] = HIDDEN
            out.append(HIDDEN)
            inside = False
        elif KEY_BODY.search(line) or (inside and KEY_MORE.search(line)):
            out.append(HIDDEN)
        else:
            alone = inside and out[-1:] == [HIDDEN] and KEY_LAST_ALONE.search(line)
            out.append(HIDDEN if alone else redact(line))
            inside = bool(begin) and not KEY_END.search(line, begin.end())
    return out


# For Minecraft logs, on top of redact(): anything typed into login plugins (including their admin and 2FA commands), and IP addresses.
LOGIN_COMMAND = re.compile(r"(?i)(issued server command: /(?:\w+:)?(?:login|log|l|register|reg|unregister|unreg|"
                           r"changepassword|changepass|changepw|cp|authme|nlogin|loginsecurity|ls|librelogin|jpremium|"
                           r"2fa|totp|pin)\s).*")
OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IP = re.compile(
    r"/\[?[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(?:%\w+)?\]?:\d{1,5}\b"   # /[2001:db8::1]:51234, as Java prints it
    r"|(?<![\d.])(?:" + OCTET + r"\.){3}" + OCTET + r"(?!\.?\d)(?::\d{1,5}\b)?"  # 1.2.3.4, with or without a port
    r"|(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![\w:])"          # full IPv6 (12:00:00 is too short)
    r"|(?<![\w:])(?=[0-9A-Fa-f:]{0,37}::)[0-9A-Fa-f:]{3,39}(?![\w:])")       # shortened IPv6


def clean(line):
    return IP.sub("[REDACTED-IP]", LOGIN_COMMAND.sub(r"\1[REDACTED]", redact(line)))
