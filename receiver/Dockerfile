FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
WORKDIR /app

COPY receiver.py fragproto.py ./

EXPOSE 9001/udp
CMD ["python", "receiver.py"]
