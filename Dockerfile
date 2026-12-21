FROM python:3.12-slim
# Read-only rootfs (compose) + no bytecode pyc writes; unbuffered logs.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# iptables/iproute2 are baked in so the CI live smoke can insert the NFQUEUE
# rule with dropped capabilities (no --privileged, no runtime apt-get).
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libnetfilter-queue-dev iptables iproute2 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir . 'NetfilterQueue>=1.1'
ENTRYPOINT ["python", "main.py"]
CMD ["--mode", "replay"]
