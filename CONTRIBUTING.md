# Contributing to Fork Commons

Thank you for helping. Fork Commons builds free, open-source software for town halls, local newsrooms, public media and shared workshops, held in trust for the public.

This guide applies to every repository in the [forkcommons](https://github.com/forkcommons) organization that doesn't have a contributing guide of its own. Repositories in [townlight](https://github.com/townlight) and [scottconverse](https://github.com/scottconverse) may have their own guide; when one does, follow it. The house rules below apply everywhere.

## You don't need to write code

These are the ways to help, with the most useful first:

1. **Try it and say what broke.** A clear report from a real town, station, newsroom or makerspace is the most useful contribution there is.
2. **Test on your own hardware,** especially the older or low-end computers that small towns and stations actually have.
3. **Improve the manuals, plain-language help and translations.** This needs judgment more than code.
4. **Bring your town.** [CivicCast Brief](https://civiccastbrief.org) already covers eight Colorado towns. Its [Set up a city](https://github.com/scottconverse/civiccast-brief/blob/main/docs/set-up-a-city.md) guide shows how to add yours.
5. **Fix an issue,** yourself or with an AI agent, following the house rules.

## Ask first, then build

- Questions, ideas and "would this work for my town?" go in an [issue on the site repository](https://github.com/forkcommons/forkcommons.org/issues/new), where everyone can see the answers. For one product, use that product's own issue tracker.
- To write privately, email Scott Converse at [sconverse@gmail.com](mailto:sconverse@gmail.com).
- Bugs go in the issue tracker of the product's own repository. A good report says what you did, what you expected, what happened instead, whether you were on Windows or a Mac, and which version of the product you used. A screenshot helps.

## Contributions made with AI agents are welcome

Fork Commons was built by one person directing AI coding agents, so changes made the same way are welcome here. Many projects now turn them away. We'd rather say plainly what a good one looks like.

### House rules

These apply to every change, whether you typed it or an agent did:

1. **Start from an issue, or open one first,** so the work is wanted before anyone spends time on it.
2. **Keep each change small enough to review in one sitting.** One issue, one pull request.
3. **Make all of the project's checks pass before you ask for review.** Many repositories have an `AGENTS.md` or `CLAUDE.md` file that tells your agent the project's rules and how to run its checks. Point your agent at it first.
4. **Say in your own words what the change does and what you tested by hand.** An agent's summary can go below that, but not instead of it.
5. **You answer for what you send.** Read the change before you submit it. Don't include passwords, keys or other secrets, or code copied from projects whose licenses don't allow it.

A change that skips these can be closed without review. That isn't personal; it keeps review time for work that's ready.

By opening a pull request, you agree that your contribution is released under the license of the repository you're contributing to.

## Making a change on Windows

You don't need the command line. You need a free GitHub account and two desktop apps:

- [GitHub Desktop](https://desktop.github.com/), to copy the project to your computer and send your change back.
- An AI coding agent that works in a desktop app, such as Claude Code in the Claude desktop app, or an agent extension in Visual Studio Code.

Then:

1. Find an issue you want to work on, or open one and wait for a reply. Comment on it to say you're taking it.
2. On the repository's GitHub page, click **Fork** to make your own copy.
3. In GitHub Desktop, choose **File > Clone repository** and pick your fork.
4. Choose **Branch > New branch** and name it after the issue, for example `fix-123-date-format`.
5. Open the project folder in your agent's app. Tell it the issue number and what it asks for, and ask it to read the README, this guide and any `AGENTS.md` or `CLAUDE.md` before it changes anything. When it's done, ask it to run the project's checks and show you the results.
6. Back in GitHub Desktop, read every changed line in the **Changes** tab. Try the change yourself in the program.
7. Write a short summary of the change, click **Commit**, then click **Push origin**.
8. Choose **Branch > Create pull request**. On GitHub, describe the change in your own words, say what you tested by hand, and link the issue.

## Making a change on a Mac

The steps are the same. GitHub Desktop and the agent apps all have Mac versions, and the menus have the same names. Some products are built for Windows first, so check the product's README to see whether it runs on a Mac before you start.
