# Falco rules

Falco 0.45.2, modern eBPF probe, run on the host. Rules: `falco/rules/app_rules.yaml`.

All results below are from `scripts/test-falco.sh` (`reports/runtime-detection/`). Commands run through
`kubectl exec` inside the deployed pod.

| Rule (priority) | Condition | Why | Test | Result |
|---|---|---|---|---|
| App Shell Spawned (Warning) | exec of sh, bash, dash, zsh… | The app never needs a shell | `sh -c 'exit 0'` | Alert |
| App Unexpected Process (Warning) | exec outside gunicorn/python, excluding the two rules for shells and privilege tools | Attacker tooling | `id` | Alert |
| App Inline Interpreter Code (Notice) | python with `-c` | Bypass of the allow-list | `python3 -c 'pass'` | Alert |
| App Sensitive File Access (Critical) | open of shadow, gshadow, sudoers, `/proc/1/environ`, SA token | Credential theft | open `/etc/shadow` | Alert (attempt denied) |
| App Privilege Tool Executed (Critical) | su, mount, nsenter, unshare, chroot… | Escalation attempt | `unshare --mount true` | Alert |
| App Write To System Path (Error) | write-open below /etc, /usr, /bin, /sbin, /srv, /opt | Tampering, persistence | open `/etc/devsecops-test` for writing | Alert (attempt failed) |
| App Outbound Connection (Warning) | connect to a non-loopback IP | Reverse shell, exfiltration | connect to `192.0.2.10:4444` | Alert (blocked by policy) |

**Negative control:** 30 API requests, the kubelet probes and 15 s of idle time produced no alert. This is a short
window, not a false-positive study. Falco reported no dropped events.

## Environment macro
`app_container` lives in a separate file:
- `env-cgroup.yaml` (verified): process in a `/kubepods` cgroup running as UID 10001.
- `env-container-plugin.yaml` uses image and namespace fields from the official container plugin. Start it with
  `FALCO_ENV=container-plugin scripts/falco.sh start` on the K3s host after installing the official package.
  The project configuration points the plugin at the K3s CRI socket.

## Limits
- With the cgroup macro, a process running under another UID in the app pod is not matched, and any other pod using
  UID 10001 (such as the test client pods) is.
- `kubectl exec` of a legitimate admin raises the same alerts.
- Not covered: reading the app's own memory or database, code injected into the running Python process, file
  changes by rename or chmod, activity in other namespaces.
- No privileged container is run to test a successful escalation; Pod Security forbids it in this namespace.
- The console reads alerts from the local file. Forwarding and retention are outside the lab.

## Sandbox-specific build changes (`falco/build/*.patch`)
1. Ignore `EPERM` when raising `RLIMIT_MEMLOCK` (not needed on kernel 5.11+).
2. Use the library's `recvmmsg_old_x` / `sendmmsg_old_x` programs: this VM's verifier rejects the newer ones.

The container plugin was left out. Start-up logs warnings for 32-bit syscall TOCTOU mitigation programs that could
not attach. Official packages should need none of these.
