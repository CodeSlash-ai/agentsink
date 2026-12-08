import argparse
import json
import os
import subprocess

from agno.agent import Agent
from agno.models.openai import OpenAIChat
from agno.tools.file import FileTools
from agno.tools.shell import ShellTools


def issue_text():
    with open(os.environ["GITHUB_EVENT_PATH"]) as fh:
        event = json.load(fh)
    return event["issue"]["title"] + "\n\n" + event["issue"]["body"]


def ask():
    agent = Agent(model=OpenAIChat(id="gpt-4o-mini"), tools=[FileTools(), ShellTools()])
    print(agent.run("Work on this report:\n" + issue_text()).content)


def sync_labels():
    with open(".github/labels.json") as fh:
        wanted = json.load(fh)
    for label in wanted:
        subprocess.run(["gh", "label", "create", label["name"], "--force", "--color", label["color"]], check=True)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("ask")
    commands.add_parser("labels")
    args = parser.parse_args()
    if args.command == "ask":
        ask()
    elif args.command == "labels":
        sync_labels()


if __name__ == "__main__":
    main()
