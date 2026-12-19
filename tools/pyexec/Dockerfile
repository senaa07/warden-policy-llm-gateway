# pyexec: per-call code sandbox image. Build context is the repo root:
#   docker build -t warden-pyexec:m4 -f tools/pyexec/Dockerfile .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 MPLBACKEND=Agg
RUN pip install --no-cache-dir \
    numpy==2.5.5 pandas==3.1.2 matplotlib==3.11.2 \
    && useradd --system --uid 10001 --no-create-home pyexec
COPY tools/pyexec/runner.py /opt/runner.py
USER pyexec
WORKDIR /work
ENTRYPOINT ["python", "/opt/runner.py"]
