import os

from crewai import Agent, Task, LLM
from crewai.tools import tool
from tools.github_tools import get_file_content

llm = LLM(model="groq/llama-3.3-70b-versatile", api_key=os.getenv("GROQ_API_KEY"))


@tool("get_file_content")
def get_file_content_tool(file_path: str) -> str:
    """Read a file from the default branch."""
    return get_file_content(file_path)


pr_drafter_agent = Agent(
    role="Codebase Analyzer",
    goal="Point at the file likely responsible for a reported bug",
    backstory="You narrow down bugs by reading code.",
    tools=[get_file_content_tool],
    llm=llm,
)


def build_task(issue_title: str, issue_body: str, issue_number: int) -> Task:
    return Task(
        description=f"Find the cause of this bug.\n\nTitle: {issue_title}\n\nReport:\n{issue_body}",
        expected_output="A file path",
        agent=pr_drafter_agent,
    )
