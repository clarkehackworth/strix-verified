import sys

import git


def changelog(since):
    repo = git.Repo(".")
    return [commit.summary for commit in repo.iter_commits(f"{since}..HEAD")]


if __name__ == "__main__":
    print("\n".join(changelog(sys.argv[1])))
