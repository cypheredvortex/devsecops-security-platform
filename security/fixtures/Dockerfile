# INTENTIONALLY INSECURE fixture - never built.
FROM python:latest
USER root
ADD . /app
RUN apt-get update && apt-get install -y openssh-server
EXPOSE 22
CMD python /app/main.py
