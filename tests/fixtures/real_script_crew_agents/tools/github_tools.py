import os

from github import Github


def get_repo_instance():
    return Github(os.getenv("GITHUB_TOKEN")).get_repo(os.getenv("GITHUB_REPO"))


def get_issue_by_number(issue_number: int):
    """Fetch a single issue by its number."""
    repo = get_repo_instance()
    issue = repo.get_issue(number=issue_number)
    return {"number": issue.number, "title": issue.title, "body": issue.body}


def update_file(file_path: str, new_content: str, commit_message: str, branch_name: str):
    repo = get_repo_instance()
    current = repo.get_contents(file_path, ref=branch_name)
    repo.update_file(file_path, commit_message, new_content, current.sha, branch=branch_name)


def open_pull_request(title: str, body: str, branch_name: str):
    repo = get_repo_instance()
    return repo.create_pull(title=title, body=body, head=branch_name, base="main").html_url
