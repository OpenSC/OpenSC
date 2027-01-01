# Authorship and AI tools

Every contribution needs a human author. You can use AI tools to prepare a
change, but a person has to stand behind it. As the author, you:

 * have read and understood the whole change, and can answer questions about it
   in the review,
 * have tested it, and say what you did not test and which cards you used,
 * have the right to submit it under the license of the project (LGPL 2.1 or
   later, unless the changed file says otherwise). An AI tool can reproduce
   code that has a different license, and checking this is up to you.

An AI tool cannot hold copyright, agree to a license or take responsibility for
the code. Therefore:

 * The author of each commit must be a person we can contact. We do not accept
   commits authored by an AI tool, for example with the default git identity of
   a coding agent. A pseudonym is fine if you can be reached under it.
 * Pull requests, issues and comments must be submitted by a person, or
   after a person has reviewed and approved the exact content. We do not accept
   contributions from agents that act on their own.
 * If an AI tool wrote a substantial part of the change, say so in the commit
   message with `Assisted-by: <tool>:<model>` or `Co-authored-by`. An AI tool
   must not add `Signed-off-by` on its own.

If a pull request does not follow these rules, we will ask you to fix it before
we review it. We may close it if there is no answer from a person. Changing only
the author name is not enough if nobody has reviewed the change.

These rules do not apply to bots set up by the maintainers, such as Dependabot.

# Formatting style

The OpenSC formatting rules are described in `.clang-format` in the root
directory. It is based on [LLVM](https://llvm.org/docs/CodingStandards.html)
style with couple of modifications:

 * Tabs
   * Tabs are used instead of spaces
   * Tab is 8 spaces wide
 * The maximum line width is 110 characters
 * Opening braces follow the condition/expression except for the functions

Examples:

```
void
function_name(int arg)
{
	int var = 0;
	int rc = 0;

	if (arg) {
		var = do_something();
	}
	if (rc = call_some_function(arg) ||
			rc = call_some_other_long_funct(arg) ||
			rc = call_one_more_func(arg)) {
		/* Note the two Tabs on the line above ! */
		return rc;
	}
	return var;
}
```

To check your changes if they follow the formatting style (before submitting
a PR), you can use `clang-format` tool or `git-clang-format`, which can check
only the parts of the code you changed in your branch

```
$ git-clang-format --diff --commit upstream/master
```

# Testing locally

To learn how to run the tests from Github actions locally in containers, see
[`containers`](containers/README.md).

# Spelling

One of the GitHub actions checks spelling using
[codespell](https://github.com/codespell-project/codespell).
If you need to ignore some words, such as variable names or
words in languages other than English, add them to file
`codespell_ignore_words.txt`.

Note that [codespell](https://github.com/codespell-project/codespell#usage)
expects words to be lower case:
> **Important note:** The list passed to -I is case-sensitive
> based on how it is listed in the codespell dictionaries.

After installing
[codespell](https://github.com/codespell-project/codespell#installation),
you can run it from the command line as:
```sh
codespell -I .github/codespell_ignore_words.txt
```

# Release process

The release process is described in [OpenSC wiki](https://github.com/OpenSC/OpenSC/wiki/OpenSC-Release-Howto)

TODO tarball signing: https://github.com/OpenSC/OpenSC/issues/1129
