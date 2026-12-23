# pyexec: per-call code sandbox image. Build context is the repo root:
#   docker build -t warden-pyexec:m4 -f tools/pyexec/Dockerfile .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 MPLBACKEND=Agg
RUN pip install --no-cache-dir \
    numpy==2.5.5 pandas==3.1.2 matplotlib==3.11.2 \
    && useradd --system --uid 10001 --no-create-home pyexec
# Chart defaults for every program: appended to matplotlib's own rc file (the runner starts the code
# with a fresh environment, so MATPLOTLIBRC would not reach it), and the label hook.
COPY tools/pyexec/matplotlibrc /tmp/matplotlibrc
COPY tools/pyexec/sitecustomize.py /usr/local/lib/python3.12/site-packages/sitecustomize.py
RUN cat /tmp/matplotlibrc >> "$(python -c 'import matplotlib; print(matplotlib.matplotlib_fname())')" \
    && rm /tmp/matplotlibrc
COPY tools/pyexec/runner.py /opt/runner.py
USER pyexec
WORKDIR /work
ENTRYPOINT ["python", "/opt/runner.py"]
