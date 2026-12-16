# mcp-gateway for remote (Streamable HTTP) upstream servers. Stdio upstreams need their own runtime
# (node, uv, ...) in the image: extend this one with FROM mcp-gateway and install what they need.
FROM python:3.13-slim AS build
ARG VIGIL_REF=main
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels \
      "mcp-vigil @ https://github.com/ozgurcanyildiz/mcp-vigil/archive/refs/heads/${VIGIL_REF}.zip" .

FROM python:3.13-slim
RUN useradd --system --uid 10001 --home /home/mcp --create-home mcp \
 && mkdir -p /state && chown mcp /state
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels mcp-gateway && rm -rf /wheels
USER mcp
WORKDIR /state
VOLUME /state
EXPOSE 8766
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(urllib.request.urlopen('http://127.0.0.1:8766/healthz').status != 200)"
# Set MCP_GATEWAY_TOKEN; binding 0.0.0.0 without it is refused.
ENTRYPOINT ["mcp-gateway"]
CMD ["serve", "-c", "/config/mcp-gateway.toml", "--host", "0.0.0.0"]
