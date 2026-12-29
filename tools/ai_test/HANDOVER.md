# Handover: testing local models on your own computer

For the person at the computer, and for the Claude (or other assistant) that takes over there. Everything it needs is
here, so it should not have to read the whole repository.

## What this is about

Trawl's AI review has a quick look made for small models that run on your own computer. Trawl picks the strongest
records of a case and asks about them in a few short questions, each answered in a fixed form, then asks once more about
strong findings that were passed over. The model is never trained. What gets better is Trawl: which records it shows, how
it asks and what it checks afterwards.

So far one model was tried: Qwen3 4B Instruct 2507 at 4 bits, with no graphics card. It named 89 of the 102 main facts of
15 made-up break-ins, in 6 to 32 minutes a case. Trawl was improved on those same cases, so that number flatters it.

Qwen3.5 9B on an RTX 3070 Ti (8 GB) named 90 of the same 102, in under a minute a case. On the first four unseen cases
(`insider`, `gpo`, `macro` and the harmless `busyit`), run once in December 2026, Qwen3 4B, Qwen3.5 9B and a large Claude model
in a chat each named 15 of 22 facts. Only 16 were in the records Trawl showed them.
Trawl was then changed because of that: a question now also has unusual records from around its findings. Asking a model
of each claim whether it looks ordinary was tried too and taken out again: Qwen3 4B called seven of its eight claims in
the insider case ordinary, the theft among them, and the quiet machine suspicious. Of the 22 facts 20 are in the records now, and 96 of the 102 known ones, where it
was 92. **So those four are known ones from here on** (`seen.json`).

When no finding but remote support is strong, Trawl asks one more question, about the less usual files, shares, web pages
and sign-ins. On 27 December 2026 Qwen3 4B did four new unseen cases on the same graphics card, three times with that
question and three times without. Where an employee took data, it named 3 of 5 facts every time with it and none without.
In the two where nothing bad happened, it called ordinary work suspect about as often either way; with the question it
made three or four more claims in one of them, all marked unsure. In the fourth case the question is not asked, and it
named 1 or 2 of 6 facts. So the question stays. Nothing was changed because of these four, so they still count as unseen.

**The questions now**

1. How good is it on cases it was never tuned on? They are the files in `cases/`.
2. Is a larger model better, and how long does it take on a graphics card? The two to compare are Qwen3 4B, tried here
   already, and Qwen3.5 9B.
3. How far are they from a large model in a chat, such as Claude, given the same records?

## Do this first: no assistant needed

You need [Node](https://nodejs.org) 20 or later, Python 3.9 or later, git and [Ollama](https://ollama.com). On Windows, in
PowerShell:

```powershell
git clone https://github.com/dandwhelan/trawl-dfirkit
cd trawl-dfirkit
py setup_ai.py --model qwen3:4b-instruct --no-start
py setup_ai.py --model qwen3.5:9b --no-start
py analyst.py          # the list of models shows their names; close it again with Ctrl+C
py tools\ai_test\run.py --model qwen3-4b
py tools\ai_test\run.py --model qwen3.5
```

On Linux and macOS it is `python3` and `/` instead. `--model` is any part of a model's name. If two models have that part
in their name, give the whole name.

- With 8 GB of graphics memory the 4B model (2.5 GB) fits with room to spare. Qwen3.5 9B is 6.6 GB, so it is close. While a
  case runs, `ollama ps` should say `100% GPU`. If it names the CPU as well, part of the model did not fit and it will be
  much slower: close games and browsers and try again.
- It can be stopped and started again: finished cases are kept. Nothing is sent off the computer and nothing costs money.
- The answer is one small file for each model: `tools/ai_test/results/<model>/summary.md`.

**To save tokens, give the assistant only the `summary.md` files.** Running the cases uses none of its tokens. What does is
reading: the full answers beside the table are long, so open one only for a case that needs explaining.

## The same cases by hand, in a chat

```powershell
node tools\ai_test\prompts.js prompts
```

It writes `prompts\case-1.txt` and so on, one for each unseen case. For each one, start a new chat with nothing else in it,
no project and no web search, paste the whole file, and save the answer as plain text under the same name in a folder of
its own, such as `answers\large-model\case-1.txt`. Then:

```powershell
py tools\ai_test\run.py --answers answers\large-model
```

The files are numbered because a name would give the answer away, so do not tell the chat what sort of case it is. It gets
the records that a model reading 8,000 tokens gets, but all at once and in one answer, and it is not asked again about what
it passed over. So the comparison is close and not exact. A fact whose record was not among them cannot be named by any model.

## Then, if you want an assistant to go on

Paste this into Claude Code, started in the `trawl-dfirkit` folder:

> Read tools/ai_test/HANDOVER.md and the summary.md files under tools/ai_test/results. Do not read the rest of the
> repository unless a step needs it. Tell me in under 200 words how the models compare on the unseen cases, and which one
> to recommend for 8 GB of graphics memory. Then stop and give me options.

## Rules for the assistant

- **Keep the unseen cases unseen.** Never change a prompt, a rule or the choice of records because of how a model did on
  a case in `cases/`. Once that is done the case is a known one: say so, move it to `cases/known/`, and have new ones written
  for the next test, by a model that has not worked on Trawl. `NEW-CASES.md` is the whole brief for it. Never change its facts after seeing an answer.
- **Tune on the known cases only** (`tests/stories.json`), one change at a time, and run the same cases before and after.
  Answers differ a little from run to run, so one fact more or less on one case shows nothing.
- **Count false alarms as well.** `quiet` and `busyit` are not break-ins. Read what was claimed there: likely may
  only mean that a thing was done. It is a false alarm when the claim calls it an attack.
- **The score only looks for words.** Before saying that a model is good, read its claims on two cases by hand.
- Nothing done for a small model may change what Claude is sent. Trawl never has the model's words in its own findings.
- When a model has been measured, change its line in `backend/local_models.json` and the README's "How good is a small
  one?". Say how many cases, on what hardware, and that the facts were counted by words.
- Work on a branch and open a pull request. `CLAUDE.md` has the rules of the repository and how to test.

## Where things are

| What | Where |
| --- | --- |
| The runner, what it does for one case, and the prompts for a chat | `run.py`, `review.js`, `prompts.js` here |
| The made-up cases that are known | `docs/sample.js`, `STORIES` |
| What each of those should show | `tests/stories.json`, `seen.json` here |
| The unseen cases, records and answers in one file each | `cases/`, read by `case.js`; `NEW-CASES.md` says how to write one |
| The questions a small model is asked | `guided` in `docs/analyst.js` |
| Which records it gets, and the checks on its claims | `aiGuide`, `aiSteps`, `aiStep`, `aiClaims`, `aiAgain`, `aiSum` in `docs/worker.js` |
| Talking to Ollama, LM Studio and llama.cpp | `backend/local_ai.py` |

`tools/build_static.py` has to be run after a change under `docs/` or `web/`.

## What it is known to do badly

- It names some facts only in part, gets the odd date wrong, and mixes up what a tool is for.
- Break-ins through an ordinary remote help program: 4 of 6 facts in each of two cases.
- A case with a great many strong findings: in the longest one 31 of 69 were in none of its claims. Trawl lists them.
