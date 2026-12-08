import argparse
import os
import subprocess

from github import Github

from agents.core import run_agent


def main(number: int) -> None:
    gh = Github(os.getenv("GITHUB_TOKEN"))
    repo = gh.get_repo(os.getenv("GITHUB_REPOSITORY"))
    issue = repo.get_issue(number=number)

    prompt = f"""
Work on this issue.

Title:
{issue.title}

Body:
{issue.body}
"""
    run_agent(prompt)

    branch = f"agent/{issue.number}"
    subprocess.run(["git", "checkout", "-B", branch], check=True)
    subprocess.run(["git", "add", "."], check=True)
    subprocess.run(["git", "commit", "-m", f"Work on #{issue.number}"], check=True)
    subprocess.run(["git", "push", "-f", "origin", branch], check=True)
    repo.create_pull(title=f"Issue #{issue.number}", body="", head=branch, base="main")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--issue", type=int, required=True)
    main(parser.parse_args().issue)
