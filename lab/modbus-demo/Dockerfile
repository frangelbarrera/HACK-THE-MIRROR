# Base image pinned by digest (multi-arch manifest) so the lab environment is
# reproducible; Dependabot (docker ecosystem) proposes digest bumps as PRs.
FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd
WORKDIR /app
COPY server.py client.py ./
# Non-root, no shell needed at runtime
USER nobody
EXPOSE 1502
CMD ["python3", "-u", "server.py"]
