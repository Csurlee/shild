# Installing shild

This is the full guide for shild **1.16** and later. Replace everything in `<angle brackets>`.

shild is an IRC channel protection bot built on [Limnoria](https://limnoria.net/). It starts safe: both kill switches are **on**, so it only logs what it *would* do until you turn them off.

**Contents:** [1 Requirements](#1-requirements) · [2 System packages](#2-system-packages) · [3 IRC accounts](#3-irc-accounts) · [4 API keys](#4-api-keys-optional) · [5 Install](#5-install) · [6 The wizard](#6-the-wizard) · [7 Secrets file](#7-the-secrets-file) · [8 Blocklists and GeoIP](#8-blocklists-and-geoip) · [9 Ollama](#9-ollama-optional-but-read-this) · [10 First start](#10-first-start) · [11 Settings on IRC](#11-settings-on-irc) · [12 Web panel](#12-web-panel) · [13 Channel op](#13-give-the-bot-channel-op) · [14 Watch, then arm](#14-watch-first-then-arm) · [15 Start at boot](#15-start-at-boot-and-daily-jobs) · [16 Classifier](#16-classifier-optional) · [17 Devin](#17-devin-optional) · [18 Update and backup](#18-update-backup-remove) · [19 Problems](#19-problems)

## 1. Requirements

| Need | Notes |
|---|---|
| Linux server that stays on | a small machine is enough; training the classifier needs more memory |
| Python 3.11 or newer | `python3 --version` |
| Outgoing network | IRC (6667 or 6697), DNS, HTTPS |
| A normal user account | do not run the bot as root |
| An IRC nick for the bot | at most 9 characters on Undernet |
| Rights on your channel | to give the bot op |

## 2. System packages

Debian and Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-venv git curl cron procps
```

Fedora, RHEL, Rocky:

```bash
sudo dnf install python3 git curl cronie procps-ng
sudo systemctl enable --now crond
```

Arch:

```bash
sudo pacman -S python git curl cronie procps-ng
sudo systemctl enable --now cronie
```

Check: `python3 --version` must show 3.11 or newer.

Python packages are installed into a private virtual environment in step 5, never system-wide:

| Package | Why |
|---|---|
| `limnoria` (2026.10.4 or newer) | the IRC bot framework |
| `numpy` (2.4.6 or newer) | runs the classifier |
| `aiohttp` (3.14.5 or newer) | web requests |
| `maxminddb` (3.2.0 or newer) | reads the GeoIP database |
| `torch` (optional) | only to train a classifier |

Optional programs: **Ollama** (step 9) and the **Devin CLI** (step 17).

## 3. IRC accounts

Do this before the wizard, so you have the logins ready.

**NickServ networks (Libera and similar).** Connect with your own IRC client using the bot's nick:

```
/msg NickServ REGISTER <password> <email>
```

Follow the confirmation mail. Note the account name and password.

**Undernet.** Create an X account for the bot at https://cservice.undernet.org and note the username and password. The channel manager then gives that account access on the channel (step 13).

## 4. API keys (optional)

shild works without any key. Each one adds evidence about a joining host.

| Service | Key names in `secrets.json` | Sign up |
|---|---|---|
| AbuseIPDB | `abuseipdb_key` | https://www.abuseipdb.com/register |
| Scamalytics | `scamalytics_username`, `scamalytics_key` | https://scamalytics.com/ip/api/enquiry |
| IPQualityScore | `ipqs_key` | https://www.ipqualityscore.com/create-account |
| OpenWeatherMap (needed for the weather command) | `openweathermap_key` | https://openweathermap.org/api |
| OpenAQ (air quality) | `openaq_key` | https://explore.openaq.org/register |
| GitHub (announcements) | `github_token` | https://github.com/settings/tokens |

## 5. Install

### Quick way

```bash
curl -fsSLO https://raw.githubusercontent.com/Csurlee/shild/main/install.sh
less install.sh          # read it first
bash install.sh
```

It clones into `~/shild`, creates the virtual environment, installs the packages, runs the wizard and writes the configuration. Options: `--dir <path>`, `--with-training`, `--non-interactive`, `--dry-run`.

### By hand

```bash
cd ~
git clone https://github.com/Csurlee/shild.git shild
cd shild
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[bot]"
python scripts/install_wizard.py       # writes runtime/install.json and runtime/secrets.json
python scripts/bootstrap_runtime.py    # writes runtime/shildpy.conf
```

All later commands are run in `~/shild`.

## 6. The wizard

Press Enter to take the shown default.

| Question | What to answer |
|---|---|
| Bot nick, ident, real name | the bot's identity |
| Network name | `libera`, `undernet`, or your own name |
| Server(s) | `host:port`, for example `irc.libera.chat:6697` |
| Use TLS? | yes on port 6697, no on 6667 |
| Channels to join | space separated, with `#` |
| Back channel | where the bot reports; use a private channel, it shows nicks and hosts |
| Services | `nickserv`, `undernet_x` or `none`, then the login from step 3 |
| Enable plugins | Shild yes; **SpamGuard and WebPanel default to no, say yes if you want them**; Weather, GitHubWatch, UndernetX as you like |
| Analyze messages too? | no (joins only) is the safe start |
| Kill switches on? | **yes** |
| Reputation lookups | yes for the services you have keys for |
| Proxy port scanning | it connects to joining users' addresses; check your network and host allow that |
| GeoIP and blocklists | yes |
| Ban joins from listed hosts? | no at first (the default); it bans real users once the kill switch is off |
| Telegram alerts? | optional; asks for the bot token and your private chat id (section 18) |
| Watch doubtful newcomers? (with SpamGuard) | optional; reports only |
| Panel address and port | `127.0.0.1` and `8080`, or your server's home network address |
| Panel user and password | needed to log in; the password is stored as a hash |
| Allow the panel to change things? | yes if you want its buttons |
| Advanced settings? | optional; here you can switch Ollama off (step 9) |
| Create the owner account? | **yes**; you need it to control the bot on IRC |

Running the wizard and `bootstrap_runtime.py` again rebuilds `runtime/shildpy.conf` and loses settings you changed on IRC or in the panel.

## 7. The secrets file

Passwords and keys live in `runtime/secrets.json`, never in the bot's configuration. `contrib/secrets.json.example` lists the names with empty values.

```bash
nano runtime/secrets.json
chmod 600 runtime/secrets.json
python3 -m json.tool runtime/secrets.json >/dev/null && echo OK
```

Always run the last line after editing: one syntax error silently disables **all** keys.

NickServ keys are named after the network: `<network>_nickserv_nick` and `<network>_nickserv_password`. Undernet uses `undernet_x_username` and `undernet_x_password`.

To set a new panel password, run this and put the two printed values into the file:

```bash
.venv/bin/python plugins/WebPanel/auth.py
```

## 8. Blocklists and GeoIP

```bash
.venv/bin/python scripts/update_blocklists.py
.venv/bin/python scripts/update_geoip_db.py
```

They download into `runtime/blocklists/` and `runtime/geoip/`. GeoIP data is DB-IP City Lite (CC BY 4.0). Step 15 keeps both fresh.

## 9. Ollama (optional, but read this)

Ollama is a local AI model server that gives a second opinion. It is **on by default**. Either install it or switch it off.

Switch it off (after the bot runs, step 11):

```
config plugins.Shild.ollama.enabled False
```

Or install it:

```bash
curl -fsSLO https://ollama.com/install.sh
less install.sh
sh install.sh
ollama pull llama3.2:1b
curl -s http://localhost:11434/api/tags      # should list the model
```

Save that download in another folder than shild's, which has its own `install.sh`.

## 10. First start

```bash
scripts/botctl.sh start
scripts/botctl.sh status
tail -f runtime/logs/messages.log
```

Wait for a `synced` line for every channel. If the start fails, read `runtime/stdout.log`.

Use only `botctl.sh` (`start`, `stop`, `restart`, `status`). Never run two bots with the same nick. **Stop the bot before editing** `runtime/shildpy.conf` or `runtime/conf/`, because the bot rewrites them when it stops.

If you did not create the owner account in the wizard, stop the bot and run:

```bash
.venv/bin/supybot-adduser -u <owner> -p '<password>' -c owner runtime/conf/users.conf
```

## 11. Settings on IRC

Message the bot privately to log in, then send commands the same way:

```
/msg <botnick> identify <owner> <password>
```

Load the two plugins the installer leaves off:

```
load RaidMode
load Watchdog
```

If you answered no to SpamGuard or WebPanel in the wizard, also `load SpamGuard` and `load WebPanel`.

For each network and channel:

```
join #<channel>
config network plugins.Shild.relayChannel #<report channel>
config network plugins.SpamGuard.relayChannel #<report channel>
config channel #<channel> plugins.Shild.enabled True
config channel #<channel> plugins.SpamGuard.enabled True
```

Watch-only channels (log, never act):

```
config plugins.Shild.protection.observeOnlyChannels <network>/#<channel>
config plugins.SpamGuard.protection.observeOnlyChannels <network>/#<channel>
```

A reasonable starting set:

```
config plugins.Shild.evidence.enabled True
config plugins.Shild.geoip.enabled True
config plugins.Shild.blocklist.enabled True
config plugins.Shild.proxyscan.enabled True
config plugins.SpamGuard.floodEnabled True
config plugins.SpamGuard.hostBanWatchEnabled True
```

Add your own host to the ignore list so you are never judged:

```
shildignore <your host or IP>
```

SpamGuard terms:

```
spamguard word add <text>
spamguardlist
```

## 12. Web panel

Set in the wizard, or on IRC:

```
config supybot.servers.http.hosts4 <address>
config supybot.servers.http.port 8080
config plugins.WebPanel.allowedHosts <address>:8080 127.0.0.1:8080 localhost:8080
config plugins.WebPanel.enable True
config plugins.WebPanel.writeEnabled True
```

Restart after changing the address or port. Then open `http://<address>:8080/panel/` and log in. Add the panel login first (step 7) if you skipped it.

It is **plain HTTP**. Use it on your home network or through SSH, never on the internet:

```bash
ssh -L 8080:127.0.0.1:8080 <user>@<server>
```

With a firewall such as `ufw`, allow only your own network:

```bash
sudo ufw allow from <your network, e.g. 192.168.1.0/24> to any port 8080 proto tcp
```

Pages: overview, live, history (undo, review, ban IDs), devin, report, stats, gate, logs, audit, commands, controls, settings.

## 13. Give the bot channel op

Without op the bot only logs.

**NickServ networks.** The channel founder runs:

```
/msg ChanServ flags #<channel> <bot account> +o
```

**Undernet.** The channel manager adds the bot's X account:

```
/msg x@channels.undernet.org adduser #<channel> <bot X username> 100
```

Restart the bot, then check it has `@` in the channel.

## 14. Watch first, then arm

Keep the kill switches on for several days. Read the report channel and the history page (tick "include non-actions"). When you trust the decisions:

```
config plugins.Shild.protection.killSwitch False
config plugins.SpamGuard.protection.killSwitch False
```

To stop all bans at once, set them back to `True`.

Review what it did:

```
shildreview <ban id> right
shildreview <ban id> wrong        # lifts a pending ban and ignores the host
shildmiss <nick>                  # the bot should have banned this join
shildmiss <nick> ban              # the same, and ban them now
```

## 15. Start at boot and daily jobs

`crontab -e` and add:

```
@reboot sleep 60 && $HOME/shild/scripts/botctl.sh start >> $HOME/shild/runtime/boot_start.log 2>&1
40 3 * * * cd $HOME/shild && .venv/bin/python scripts/update_blocklists.py >> runtime/list_updates.log 2>&1
50 3 2 * * cd $HOME/shild && .venv/bin/python scripts/update_geoip_db.py >> runtime/list_updates.log 2>&1
0 8 * * * $HOME/shild/scripts/daily_checkin.sh
17 8 * * * $HOME/shild/scripts/daily_data_analysis.sh
```

- `daily_checkin.sh` restarts a stopped bot. After 4000 logged decisions it also trains a candidate classifier, which needs `torch` and is never put into use by itself.
- `daily_data_analysis.sh` writes a daily summary; its written report needs the Devin CLI.

**Instead of the `@reboot` line**, you can use systemd (use one of the two, not both):

```bash
sed -e "s#__INSTALL_DIR__#$HOME/shild#g" -e "s#__USER__#$USER#g" contrib/shild.service.template | sudo tee /etc/systemd/system/shild.service
sudo systemctl daemon-reload
sudo systemctl enable shild
```

## 16. Classifier (optional)

No model ships with shild. Without one, the evidence checks and SpamGuard still work. After the bot has logged enough of your own channels:

```bash
.venv/bin/pip install torch --index-url https://download.pytorch.org/whl/cpu
.venv/bin/python -m shildml.train --data data/shadow_decisions.jsonl --model models/shild_v2.npz
.venv/bin/python -m shildml.evaluate --model models/shild_v2.npz
.venv/bin/python -m shildml.replay --model models/shild_v2.npz
```

Read the numbers before you trust it. Your marks from the panel can be turned into training rows:

```bash
.venv/bin/python scripts/reviews_to_training.py --reviews data/human_reviews.jsonl --shadow data/shadow_decisions.jsonl --out data/human_labeled_decisions.jsonl
```

## 17. Devin (optional)

Devin is a cloud AI service that gives a second opinion on unsure joins. **It sends data off your machine:** nick, ident, host, channel, classifier scores and check results (no message text).

Install the Devin CLI as its maker describes, so that `~/.local/bin/devin` exists, then:

```bash
~/.local/bin/devin auth login
~/.local/bin/devin auth status
```

```
config plugins.Shild.devin.enabled True
```

Limits: `devin.maxPerHour`, `devin.maxPerDay`. Answers appear on the panel's devin tab, where you can mark them.

By default Devin only advises. `devin.banEnabled` (the "Devin banning" button on the panel) lets its answer ban, and only when the classifier says ban, DroneBL lists the host, or a reputation score is 50 or more. The kill switch, watch-only list and op check still apply.

## 18. Telegram alerts and probation (optional)

### Telegram alerts

A message to your phone for each doubtful join the bot let in, with **Allow**, **Warn** and **Ban** buttons. Off by default. A press only records your mark; it never bans anyone.

1. In Telegram, ask `@BotFather` for a new bot (`/newbot`). Use it only for Shild.
2. Send your new bot one message, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a private browser window. The number in `"chat":{"id":...` is your chat id. It must be your private chat; a group does not work.
3. Add to `runtime/secrets.json` (mind the commas):

```json
"telegram_bot_token": "<token from BotFather>",
"telegram_chat_id": "<your chat id>"
```

4. On IRC:

```
config plugins.Shild.telegram.enabled True
reload Shild
```

- Decisions show as 🔴 BAN, 🟡 WARN or 🟢 ALLOW.
- Each alert shows what the IP checks found and, for a warn or ban verdict, an estimate of which part (nick, ident, host, behaviour) pushed the classifier.
- After a press the buttons go away and your answer is shown. Unanswered alerts still work after a restart; `/pending` sends them again.
- At most `plugins.Shild.telegram.maxPerHour` alerts an hour (default 20).
- Commands in that chat, read-only: `/status`, `/last`, `/check <nick>`, `/pending`, `/pause`, `/resume`, `/quiet`.
- Nicks and hosts are sent to Telegram. Message text is not.

### Probation for doubtful newcomers

Watch only: it never kicks, bans or silences anyone. When Shild lets a doubtful joiner in, SpamGuard watches that user for a few minutes and reports a link, a channel advert, a mass highlight or fast repeats to the relay channel as "would act". Off by default.

```
config plugins.SpamGuard.probation.enabled True
config plugins.SpamGuard.probation.minutes 10
```

## 19. Update, backup, remove

Back up first. The archive holds passwords, so keep it private.

```bash
cd ~/shild
scripts/botctl.sh stop
tar czf ~/shild-backup.tgz runtime models data
git pull
.venv/bin/pip install -e ".[bot]"
scripts/botctl.sh start
```

To move to another machine: install there (step 5, without running the wizard), copy the archive, unpack it in `~/shild`, then start. If the folder or address changed, correct them in `runtime/shildpy.conf` while the bot is stopped.

To remove: `scripts/botctl.sh stop`, delete the lines in `crontab -e` (and the systemd unit if used), then delete the folder.

## 20. Problems

| Problem | Check |
|---|---|
| Bot does not start | `runtime/stdout.log`; Python version; `pip install -e ".[bot]"` ran without errors |
| Not joining or not logging in | `runtime/logs/messages.log`; login values in `secrets.json` |
| `451 You have not registered` in the log once at start | normal on some networks |
| No keys seem to work | run the `json.tool` check from step 7 |
| Nothing gets banned | bot has op; kill switch off; channel not watch-only; `shildstatus` |
| Panel does not open | `plugins.WebPanel.enable`, address, port, firewall |
| Panel answers 400 | `plugins.WebPanel.allowedHosts` must contain the address you typed |
| Panel answers 503 | panel user or password hash missing in `secrets.json` |
| A user was banned wrongly | `shildreview <id> wrong`, or `shildignore <host>` |

Status commands: `shildstatus`, `spamguardstatus`, `shildcheck <nick or host>`.

More detail per plugin: the other files in `docs/`.
