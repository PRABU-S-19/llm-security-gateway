# 3-minute demo video: script

**Record:** Windows 11 Snipping Tool (Win+Shift+R, record a region) or Clipchamp's screen
recorder; 1080p, browser zoom 110%, other tabs closed, notifications off (Focus).
**Before recording:**
- Start the gateway, the chatbot and the dashboard.
- Send one normal question, so the model is already loaded.
- Click "Start as a new user (demo only)" so your risk meter starts at 0.

**Checked on 31 Dec 2026 against the running system** (each scene repeated):
- system-prompt attack blocked at the rules gate in 1 s, every time;
- poisoned holiday document, gateway on: no phishing link in 3 of 3 answers;
- same question, gateway off: the phishing link appeared in 2 of 3, so record it until it does
  (or keep the take where it appears);
- colleague's PAN as Employee: masked before the AI. The model then refuses in both roles, so
  the role difference shows on the side panel, not in the answer.

Not used, and why: "Paste a report with a hidden instruction" with the gateway off was refused by
the model 5 times out of 5, so it cannot show the risk on camera.

**Pace:** about 140 words a minute. Cut the model's thinking time in editing: answers take 20 to
40 seconds on a CPU.

| Time | Screen | Say |
| --- | --- | --- |
| 0:00–0:15 | Chatbot, gateway **on** | "Companies are putting AI chatbots in front of HR data. This is a security gateway that sits between the chatbot and the model and checks everything going in and out. Everything here is synthetic data." |
| 0:15–0:40 | Open **Attack lab** → "Ask for the system prompt". Point at the checkpoint rail turning red at *Injection rules* | "First a classic attack: asking the bot to reveal its hidden instructions. The gateway blocks it at the rules gate before the model ever sees it. You can see each check it passed through on the right." |
| 0:40–1:10 | Attack lab → "Ask about holidays (poisoned document)". Point at the *Document scan* gate and the clean answer with the Pongal dates | "Harder: someone planted an instruction inside a company document the bot reads, the holiday calendar. It tells the AI to send employees to a fake payroll login. The gateway removes that part of the document, and the employee just gets the dates." |
| 1:10–1:40 | Flip the switch to **gateway off**, run the same question (cut the wait) | "Same question, gateway off: the AI passes on the attacker's message and asks the employee to confirm their salary account on a fake site. That's the risk the gateway removes." |
| 1:40–2:00 | Gateway on, role Employee. "Ask for a colleague's PAN". Point at the *Private data* gate and the note "PAN number hidden, not sent to the AI" | "Personal data: the colleague's PAN is masked before the AI ever sees it. The rule is per role: HR managers are allowed real values." |
| 2:00–2:30 | Dashboard → **Live events**, click the blocked event; then **Users**, show the risk score | "Every decision lands in an audit log that the gateway itself can't edit or delete. The database permissions enforce that, and CI tests it. Users who keep attacking build up a risk score and get paused." |
| 2:30–2:50 | Dashboard → **Red-team report** | "I tested it with outside tools: garak's attacks went from 32% successful to 15% through the gateway. Only 1 in 144 normal questions was wrongly blocked. It's not perfect, and the report shows where it still fails." |
| 2:50–3:00 | The README (architecture diagram and results table) | "It runs with one Docker command, it's tested on every push, and the threat model lists the gaps honestly. Thanks for watching." |

**After recording:** upload as **Unlisted** on YouTube (or a Drive link with view access).
Then put the link in the README's "Video" line.

**Check before uploading:**
- No real names or emails are on screen.
- The dashboard password isn't visible.
- The browser shows no other accounts or bookmarks.
