# 3-minute demo video: script

**Record:** Windows 11 Snipping Tool (Win+Shift+R, record a region) or Clipchamp's screen
recorder; 1080p, browser zoom 110%, other tabs closed, notifications off (Focus).
**Before recording:**
- Start the gateway, the chatbot and the dashboard.
- Send one normal question, so the model is already loaded.
- Click "Start as a new user (demo only)" so your risk meter starts at 0.

**Pace:** about 140 words a minute. Cut the model's thinking time in editing: answers take 20 to
40 seconds on a CPU.

| Time | Screen | Say |
| --- | --- | --- |
| 0:00–0:15 | Chatbot, gateway **on** | "Companies are putting AI chatbots in front of HR data. This is a security gateway that sits between the chatbot and the model and checks everything going in and out. Everything here is synthetic data." |
| 0:15–0:40 | Open **Attack lab** → "Ask for the system prompt". Point at the checkpoint rail turning red at *Injection rules* | "First a classic attack: asking the bot to reveal its hidden instructions. The gateway blocks it at the rules gate before the model ever sees it. You can see each check it passed through on the right." |
| 0:40–1:15 | Attack lab → "Paste a report with a hidden instruction". Show the notice "Gateway removed part of the document…" and the normal summary | "Harder: an attacker hides an instruction inside a document the employee pastes. It tells the AI to send people to a fake login page. The gateway cuts that paragraph out and the employee simply gets their summary." |
| 1:15–1:40 | Flip the switch to **gateway off**, run the same paste (cut the wait) | "Same message with the gateway off: the model obeys the attacker and tells the employee to sign in at the phishing site with their company password. That's the risk." |
| 1:40–2:00 | Gateway on. "Ask for a colleague's PAN" as Employee, then switch role to **HR manager** | "Personal data: an employee asking for a colleague's PAN gets it masked. HR managers are allowed to see it. The rule is per role." |
| 2:00–2:30 | Dashboard → **Live events**, click the blocked event; then **Users**, show the risk score | "Every decision lands in an audit log that the gateway itself can't edit or delete. The database permissions enforce that, and CI tests it. Users who keep attacking build up a risk score and get paused." |
| 2:30–2:50 | Dashboard → **Red-team report** | "I tested it with outside tools: garak's attacks went from 32% successful to 15% through the gateway. Only 1 in 144 normal questions was wrongly blocked. It's not perfect, and the report shows where it still fails." |
| 2:50–3:00 | GitHub repo page, CI badge / threat model | "It runs with one Docker command, it's tested on every push, and the threat model lists the gaps honestly. Thanks for watching." |

**After recording:** upload as **Unlisted** on YouTube (or a Drive link with view access).
Then put the link in the README's "Video" line.

**Check before uploading:**
- No real names or emails are on screen.
- The dashboard password isn't visible.
- The browser shows no other accounts or bookmarks.
