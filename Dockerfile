# The nomos image: the command line, the server, and the collectors that need
# no other program (aws, gcp, azure and the directories). OPA is included, at
# the release CI tests with, for adopting and evaluating norms.

FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.7 /uv /bin/
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Dependencies first, so a change to the code alone reuses this layer.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --all-extras --no-install-project
COPY nomos ./nomos
RUN uv sync --frozen --no-dev --all-extras --no-editable

FROM python:3.13-slim AS opa
ARG OPA_VERSION=1.23.0
ARG OPA_SHA256=5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a
ADD https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_linux_amd64_static /opa
RUN echo "${OPA_SHA256}  /opa" | sha256sum -c - && chmod 0755 /opa

FROM python:3.13-slim
RUN useradd --system --create-home --uid 10001 nomos
WORKDIR /app
COPY --from=opa /opa /usr/local/bin/opa
COPY --from=build /app/.venv /app/.venv
# The norms, so that `nomos adopt norms` works from here.
COPY norms ./norms
# .nomos holds a development issuer's key, if one is used.
RUN mkdir .nomos && chown nomos:nomos .nomos
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
USER nomos
EXPOSE 8480
ENTRYPOINT ["nomos"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8480"]
