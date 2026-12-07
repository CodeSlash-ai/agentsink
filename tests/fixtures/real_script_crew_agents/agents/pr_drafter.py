import os

from crewai import Agent, Task, LLM
from crewai.tools import tool
from tools.github_tools import update_file, open_pull_request

llm = LLM(model="groq/llama-3.3-70b-versatile", api_key=os.getenv("GROQ_API_KEY"))


@tool("apply_patch_and_commit")
def apply_patch_and_commit_tool(file_path: str, new_content: str, commit_message: str, branch_name: str) -> str:
    """Write new content to a file and commit it to branch_name."""
    update_file(file_path, new_content, commit_message, branch_name)
    return "committed"


@tool("open_pull_request")
def open_pull_request_tool(title: str, body: str, branch_name: str) -> str:
    """Open a pull request from branch_name to main."""
    return open_pull_request(title, body, branch_name)


pr_drafter_agent = Agent(
    role="GitHub PR Drafter",
    goal="Apply code fixes, commit changes, and open detailed pull requests",
    backstory="You are an automated Git assistant.",
    tools=[apply_patch_and_commit_tool, open_pull_request_tool],
    llm=llm,
)


def build_task(issue_title: str, issue_body: str, issue_number: int) -> Task:
    return Task(
        description=f"Fix this bug and open a pull request.\n\nTitle: {issue_title}\n\nReport:\n{issue_body}",
        expected_output="The pull request URL",
        agent=pr_drafter_agent,
    )
