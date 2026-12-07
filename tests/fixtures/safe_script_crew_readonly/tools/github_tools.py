import os

from github import Github


def get_repo_instance():
    return Github(os.getenv("GITHUB_TOKEN")).get_repo(os.getenv("GITHUB_REPO"))


def get_issue_by_number(issue_number: int):
    """Fetch a single issue by its number."""
    repo = get_repo_instance()
    issue = repo.get_issue(number=issue_number)
    return {"number": issue.number, "title": issue.title, "body": issue.body}


def get_file_content(file_path: str):
    return get_repo_instance().get_contents(file_path).decoded_content.decode("utf-8")
