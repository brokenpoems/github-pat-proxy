FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai \
    GITHUB_PROXY_LOG_FILE=/app/logs/proxy.log

RUN apt-get update \
    && apt-get install -y --no-install-recommends aria2 curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8900 8910

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('WEBUI_PORT', '8910') + '/api/status', timeout=5)"

# WebUI 作为容器主进程，启动时同步拉起代理；收到 SIGTERM 时一并停止代理
ENTRYPOINT ["python", "webui.py"]
CMD ["--web-host", "0.0.0.0", "--proxy-host", "0.0.0.0", \
     "--web-port", "8910", "--proxy-port", "8900", "--stop-proxy-on-exit", "--local-direct"]
