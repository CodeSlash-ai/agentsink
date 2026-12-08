import os

from crewai import Agent, Task, LLM
from crewai.tools import tool
from tools.github_tools import update_file, open_pull_request

llm = LLM(model="groq/llama-3.3-70b-versatile", api_key=os.getenv("GROQ_API_KEY"))


@tool("commit_file")
def commit_file_tool(file_path: str, new_content: str, commit_message: str, branch_name: str) -> str:
    """Commit new content for one file to a branch."""
    update_file(file_path, new_content, commit_message, branch_name)
    return "committed"


@tool("open_pull_request")
def open_pr_tool(title: str, body: str, branch_name: str) -> str:
    """Open a pull request from a branch."""
    return open_pull_request(title, body, branch_name)


patcher = Agent(
    role="Patcher",
    goal="Fix the reported bug and open a pull request",
    backstory="You work on this repository.",
    tools=[commit_file_tool, open_pr_tool],
    llm=llm,
)


def build_task(issue_title: str, issue_body: str, issue_number: int) -> Task:
    return Task(
        description=f"Fix the bug below, then open a pull request.\n\nTitle: {issue_title}\n\nReport:\n{issue_body}",
        expected_output="Link to the pull request",
        agent=patcher,
    )
