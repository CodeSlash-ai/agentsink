import os

from crewai import Crew, Process
from tools.github_tools import get_issue_by_number
from agents.pr_drafter import pr_drafter_agent, build_task


def run_pipeline():
    issue_number = int(os.getenv("ISSUE_NUMBER"))
    issue = get_issue_by_number(issue_number)
    task = build_task(issue["title"], issue["body"], issue_number)
    crew = Crew(agents=[pr_drafter_agent], tasks=[task], process=Process.sequential)
    crew.kickoff()


if __name__ == "__main__":
    run_pipeline()
