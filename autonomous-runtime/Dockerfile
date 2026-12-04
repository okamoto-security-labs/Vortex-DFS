FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATABASE_PATH=/data/runtime.db PORT=8080
WORKDIR /app
COPY app.py runtime_core.py provider.py vortex.py ./
RUN useradd --system --uid 10001 --create-home runtime && mkdir -p /data && chown runtime:runtime /data
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"
CMD ["python", "app.py"]
