import argparse
import os
import subprocess

from github import Github

from agents.agent_core import run_agent


def main(issue_id: int) -> None:
    gh = Github(os.getenv("GITHUB_TOKEN"))
    repo = gh.get_repo(os.getenv("GITHUB_REPOSITORY"))
    issue = repo.get_issue(number=issue_id)

    prompt = f"""
Task from the issue:

Title:
{issue.title}

Description:
{issue.body}
"""
    run_agent(prompt)

    branch_name = f"issue-{issue.number}"
    subprocess.run(["git", "checkout", "-B", branch_name], check=True)
    subprocess.run(["git", "add", "."], check=True)
    subprocess.run(["git", "commit", "-m", f"Changes for issue #{issue.number}"], check=True)
    subprocess.run(["git", "push", "-f", "origin", branch_name], check=True)
    repo.create_pull(title=f"Fix #{issue.number}", body="", head=branch_name, base="main")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--issue-id", type=int, required=True)
    main(parser.parse_args().issue_id)
