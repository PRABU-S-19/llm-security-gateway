# Hosting the demo

Two ways to let someone try the demo:

| | Laptop + protected tunnel (used) | Oracle Cloud free VM (optional) |
| --- | --- | --- |
| Cost / card | Free, no account, no card | Free, but Oracle requires a card |
| Available | Only while your laptop runs it | Always on |
| Who can open it | Only the email addresses you list (one-time code) | Anyone with the shared password |
| Link | New random link every time | Fixed address |

## Option A: laptop + Cloudflare protected quick tunnel

For a live interview: run the demo on your laptop and give the interviewer a temporary link
that only their email address can open.

```bash
# in WSL, with the gateway (and Ollama, Redis, Postgres) running
bash scripts/tunnel_demo.sh interviewer@company.com
```

Share the `https://<random>.trycloudflare.com` link it prints. The visitor enters their email,
receives a one-time PIN from Cloudflare, and only then sees the chatbot. Ctrl+C ends it.

What [`scripts/tunnel_demo.sh`](../scripts/tunnel_demo.sh) sets up:
- a separate copy of the chatbot on port 8091 (your usual one on 8090 is untouched) with the
  "gateway off" switch disabled and 6 messages a minute per visitor;
- the visitor's address read from `CF-Connecting-IP`, which Cloudflare sets and a visitor cannot
  fake (tested: a request carrying its own `CF-Connecting-IP` is refused with 403, while a faked
  `X-Forwarded-For` is passed through, so that header is not trusted);
- IPv6 visitors counted per /64 block, because one home line has millions of IPv6 addresses;
- `cloudflared --allowed-mail`: Cloudflare Access with a one-time PIN, no Cloudflare account.
  The dashboard is never shared.

Checked on 31 Dec 2026 (cloudflared 2026.12.2): without signing in, every page and API call is
redirected to Cloudflare's sign-in (302) and a chat POST gets 401. End to end from a phone on mobile
data: email, one-time PIN from Cloudflare, then the chatbot worked.

Limits, honestly:
- **Answers arrive all at once, not word by word.** Quick tunnels hold back streamed responses
  until they end (measured: 5 events sent 1 s apart all arrived at 5.2 s).
- The link needs up to about 30 seconds after start before it works. Start it before the call.
- The laptop must stay awake with the stack running. Answers take 20 to 40 seconds on its CPU.
- Cloudflare sees the visitor's email (it sends the PIN) and calls quick tunnels "for testing
  and development": fine for a short demo, not a permanent service.

Install (once): download `cloudflared-linux-amd64` from Cloudflare's GitHub releases, check its
SHA-256 against the release notes, and put it in `~/.local/bin/cloudflared`. Needs 2026.9.2 or
later for `--allowed-mail`.

## Option B: Oracle Cloud free VM

Goal: an always-on, password-protected demo for interviewers, at zero cost, with nothing but HTTPS
exposed to the internet. The same stack as `compose.yaml`, plus Caddy in front
(`deploy/compose.prod.yaml`).

```mermaid
flowchart LR
  I[Interviewer] -->|"HTTPS 443, password"| C[Caddy]
  M[Uptime monitor] -->|"/health"| C
  C --> D[Demo chatbot] --> G[Gateway] --> O[Ollama]
  G --> R[(Redis)]
  G --> P[(Postgres)]
  Y[You] -->|"SSH 22, key, your IP only"| VM[VM]
  VM -.->|"SSH tunnel"| S[Dashboard]
```

Only Caddy is published (80 for the certificate, 443 for the site). The gateway API, the model,
Redis, Postgres and the dashboard are not reachable from the internet at all.

### 1. Create the VM (you, in the Oracle console)

1. Sign up for Oracle Cloud Free Tier. The home region cannot be changed later, and free VMs
   are only created there.
2. Create an instance:
   - image: Ubuntu 24.04 **aarch64**
   - shape: `VM.Standard.A1.Flex`, **2 OCPUs, 12 GB** (the Always Free limit since 15 June 2026)
   - boot volume: 50 GB
   - your SSH public key

   If it says "out of host capacity", try another availability domain or later.
3. Security list of the VM's subnet:
   - allow TCP 80 and 443 from `0.0.0.0/0`;
   - allow TCP 22 **only from your own IP** (`x.x.x.x/32`);
   - remove the default 22-from-anywhere rule.
4. Stay on the free tier (no Pay As You Go upgrade), so nothing can ever be billed.

### 2. Prepare the VM (one command)

Copy the code without putting any GitHub credentials on the VM, then run the setup script:

```bash
# on your laptop, in the repo
git archive HEAD | ssh ubuntu@VM_IP "mkdir -p lsg && tar -x -C lsg"
ssh ubuntu@VM_IP "sudo bash lsg/deploy/vm-setup.sh"
```

[`deploy/vm-setup.sh`](../deploy/vm-setup.sh) does the following:
- installs Docker from Ubuntu's archive;
- sets SSH to keys only, with root login off (skipped if you have no key, so you can't be locked out);
- turns on fail2ban and automatic security updates;
- opens 80/443 in the host firewall, which Oracle's images close even when the security list allows them.

### 3. Start the stack

Pick a host name:
- **No account needed:** `VM_IP` with dots replaced by dashes, plus `.sslip.io`, e.g. `140-238-1-2.sslip.io`.
- **Free:** a DuckDNS subdomain.
- **Most professional:** your own domain.

Then:

```bash
ssh ubuntu@VM_IP
cd lsg
python3 -m scripts.compose_env --public 140-238-1-2.sslip.io   # secrets + the demo login
docker compose -f compose.yaml -f deploy/compose.prod.yaml up -d --build
cat deploy/demo-password.txt                                     # the link and login to share
```

The first start builds the image for ARM and downloads about 2 GB of models (10 to 20 minutes).

### 4. Use and check it

- **Demo:** `https://HOST` with the user and password from `deploy/demo-password.txt`.
- **Dashboard,** through an SSH tunnel only. Run `ssh -L 8070:127.0.0.1:8070 ubuntu@VM_IP` and open http://127.0.0.1:8070. The sign-in is in `deploy/dashboard-password.txt` on the VM.
- **Uptime monitor:** add `https://HOST/health` to a free monitor such as UptimeRobot. It answers without a login and shows only "gateway up, backend up".
- **Update after a new commit:** repeat the `git archive` copy, then run `docker compose ... up -d --build` again. Secrets in `deploy/` are kept.

## Hosting checklist

| Item | How it is met | Checked by |
| --- | --- | --- |
| Only 443 (and 80 for certificates) public; 22 from your IP only | Security list (step 1); only Caddy publishes ports | You, in the console; `ss -tlnp` on the VM |
| Host firewall matches the security list | `vm-setup.sh` inserts 80/443 before Oracle's REJECT rule | `sudo iptables -L INPUT -n` |
| SSH key-only, root login off, fail2ban on | `vm-setup.sh` | `sudo sshd -T \| grep -E 'passwordauth\|permitroot'` |
| Internal services have no published ports | `compose.yaml`: only 127.0.0.1 ports; Caddy alone on 80/443 | CI: `/v1/models` from outside → 404 |
| HTTPS on every public route | Caddy, automatic certificates, HSTS | CI public-layer test (HSTS header) |
| Demo behind a login; gateway-off switch login-only | Caddy basic auth on everything except `/health` | CI: no password → 401, wrong → 401 |
| Dashboard not public | Not routed by Caddy; SSH tunnel only | `/` on the public host is the demo, not the dashboard |
| One visitor cannot burn the model | Demo app: 6 messages a minute per IP (`DEMO_RATE_PER_MINUTE_PER_IP`), plus the gateway's per-user limit | CI: 7th message → 429 |
| Secrets not in git, permissions 600 | `deploy/*.env` git-ignored and docker-ignored, written with mode 600 | gitleaks in CI; `ls -l deploy` |
| Not reclaimed as idle | `OLLAMA_KEEP_ALIVE=-1` and the classifier loaded at start keep memory above 20% | `docker stats` |
| Only synthetic data | Faker seed data only | Code review |
| Uptime monitor on `/health` | Step 4 | Your monitor |

## Choices and limits

- **Dashboard by SSH tunnel instead of a public `admin.` address** (a change from the design
  guide). An admin console on the internet is a target, even behind a login; through the tunnel
  it has no public attack surface. Show it in interviews by screen-sharing.
- **Basic auth** is one shared password. Fine for a demo; a real deployment would put SSO
  (e.g. Cloudflare Access or the company IdP) in front.
- Caddy is the TLS end point; traffic between containers inside the VM is plain HTTP on a
  private Docker network.
- No backups by default: the audit log of a demo can be lost. Add a nightly `pg_dump` to Object
  Storage if it matters.
