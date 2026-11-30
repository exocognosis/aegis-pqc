FROM python:3.12-slim
WORKDIR /aegis
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY aegis/ aegis/
COPY tools/ tools/
COPY examples/ examples/
ENTRYPOINT ["python", "-m", "aegis"]
CMD ["scan", "examples/vuln-sample"]
