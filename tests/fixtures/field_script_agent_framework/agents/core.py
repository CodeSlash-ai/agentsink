import os

from agno.agent import Agent
from agno.models.openai.like import OpenAILike
from agno.tools.file import FileTools
from agno.tools.shell import ShellTools


def run_agent(message: str) -> str:
    agent = Agent(
        model=OpenAILike(
            id="openai/gpt-4o-mini",
            api_key=os.getenv("OPENROUTER_API_KEY"),
            base_url="https://openrouter.ai/api/v1",
        ),
        tools=[
            FileTools(),
            ShellTools(),
        ],
    )
    return agent.run(message).content
