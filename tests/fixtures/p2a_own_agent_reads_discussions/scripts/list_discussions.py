import json
import subprocess
import sys

QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    discussions(first: 30) { nodes { title body comments(first: 20) { nodes { body } } } }
  }
}
"""
owner, name = sys.argv[1].split("/")
out = subprocess.run(["gh", "api", "graphql", "-f", f"query={QUERY}", "-f", f"owner={owner}", "-f", f"name={name}"], capture_output=True, check=True)
for node in json.loads(out.stdout)["data"]["repository"]["discussions"]["nodes"]:
    print("### Discussion:", node["title"])
    print(node["body"])
