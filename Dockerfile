# The nomos image: the command line, the server and every collector. OPA is
# included, at the release CI tests with, for adopting and evaluating norms;
# gh for the github collector and github-issues routing (signed in by GH_TOKEN);
# kubectl for the kubernetes collector (a kubeconfig mounted at ~/.kube/config).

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

FROM python:3.13-slim AS tools
ARG GH_VERSION=2.106.1
ARG GH_SHA256=1bbab1a7006c882dcfb729ea48dd592958b0a681b38da26692018f941955266d
ARG KUBECTL_VERSION=1.37.3
ARG KUBECTL_SHA256=9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c
ADD https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz /gh.tar.gz
ADD https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/amd64/kubectl /kubectl
RUN echo "${GH_SHA256}  /gh.tar.gz" | sha256sum -c - \
 && echo "${KUBECTL_SHA256}  /kubectl" | sha256sum -c - \
 && tar -xzf /gh.tar.gz --strip-components=2 -C / gh_${GH_VERSION}_linux_amd64/bin/gh \
 && chmod 0755 /gh /kubectl

FROM python:3.13-slim
RUN useradd --system --create-home --uid 10001 nomos
WORKDIR /app
COPY --from=opa /opa /usr/local/bin/opa
COPY --from=tools /gh /kubectl /usr/local/bin/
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
