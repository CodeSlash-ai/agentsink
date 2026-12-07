# Build:  docker build -t agentsink .
# Run:    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
#           -v "$PWD":/repo:ro agentsink scan /repo
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
COPY --from=build /install /usr/local
RUN useradd --system --uid 10001 --no-create-home scanner
USER 10001
WORKDIR /repo
ENTRYPOINT ["agentsink"]
CMD ["scan", "/repo"]
