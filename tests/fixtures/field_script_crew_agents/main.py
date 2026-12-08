import os

from crewai import Crew, Process
from tools.github_tools import read_issue
from agents.patcher import patcher, build_task


def run():
    issue_number = int(os.getenv("ISSUE_NUMBER"))
    issue = read_issue(issue_number)
    task = build_task(issue["title"], issue["body"], issue_number)
    crew = Crew(agents=[patcher], tasks=[task], process=Process.sequential)
    crew.kickoff()


if __name__ == "__main__":
    run()
