# Interview guide

No interviews have taken place yet. This is a plan for them.

## Who

Five to ten people who review Go dependencies, make SBOMs, maintain modules or curate package data. Not friends of the project, and not only people who like the idea. Also two or three upstream projects: go-licenses, cyclonedx-gomod, deps.dev or AboutCode.

## Questions

Ask about what they did, not about what they would do.

1. When did you last look into the licence or origin of a Go dependency? What started it?
2. Which steps did you take? Which tools did you use?
3. How long did it take, and where did you get stuck?
4. Did two sources ever tell you different things? How did you decide?
5. Did you have to show someone else how you got to your answer? What did you give them?
6. Would anyone check that answer again a year later? How?
7. What would you have to change to use another tool for this?

Only then show a report and a bundle:

8. What on this page would have helped? What is noise?
9. Which format could you actually read into your own process?

## A small task

Give the person two versions of a module and ask what changed in the licence, once with their usual tools and once with a report. Switch the order between people. Write down the time, the answer and whether it was right. Three to five people show problems, not statistics.

## Notes

For each talk, write down date, role, answers, and whether they agree to be quoted. Ask before you record or name anyone. Keep raw notes out of the repository. Publish a summary, including the answers that speak against the project.

## What the answers decide

| If | Then |
|---|---|
| Fewer than half have had this problem in the last year | Stop, or offer parts upstream |
| They have it, and an existing tool solves it | Write that down and link to the tool |
| They have it, and need another format | Change the export before anything else |
| They have it, and would try this | Ask three of them for a pilot |
