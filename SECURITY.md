# Security

## Reporting a problem

Please use [private vulnerability reporting](https://github.com/williamblakedev/homelab-mcp/security/advisories/new)
rather than a public issue. Only the latest release gets fixes. This is a one-person project, so there is no
guaranteed response time.

## What it defends against

The AI model is treated as untrusted. It may be wrong, or it may be following instructions hidden in a log line.

| Threat | Defence |
|---|---|
| The model tries to run a command | There is no shell tool. Arguments travel as data and are never part of a command line |
| The model picks a service or file you didn't list | Allowlists in the tool schema, checked again on the server |
| The model restarts a game with people playing | Refused. The override asks the user through the MCP client, not the model |
| Secrets in logs reach the model | Redacted before any filtering. This is pattern matching, so **an unusual format can still get through** |
| A service swaps its log for a link to another file | A log that is itself a link is refused. A swapped parent folder is not noticed |
| Someone takes over the computer the client runs on | Only with [agent mode](README.md#lock-down-the-ssh-key), which limits the SSH key to this program and keeps the allowlist on the server |

## What it doesn't

- An MCP client that answers approval questions by itself. The protocol allows it; check your client.
- Anyone with your normal SSH key. Agent mode protects only the key you set up for it.
- Someone holding the agent-mode key can skip the approval question for a Minecraft restart, because the client asks it.
  They still can't go beyond the server's allowlist.
- **Docker access is close to root.** An SSH user who can run `docker` can do anything on that machine. The tools only
  inspect, restart and read logs, but use agent mode if you list containers.
- The audit log is on the client computer, so someone who controls that computer can edit it.
