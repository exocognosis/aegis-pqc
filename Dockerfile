FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AEGIS_HOME=/home/aegis/.aegis
RUN useradd --create-home --uid 10001 aegis
WORKDIR /aegis
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY aegis/ aegis/
COPY tools/ tools/
COPY examples/ examples/
USER aegis
ENTRYPOINT ["python", "-m", "aegis"]
CMD ["scan", "examples/vuln-sample", "--out", "/tmp/aegis-report"]
