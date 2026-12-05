FROM python:3.12-slim
WORKDIR /srv
COPY app ./app
COPY config ./config
COPY data ./data
USER nobody
EXPOSE 8080
CMD ["python", "app/server.py", "--host", "0.0.0.0", "--port", "8080"]
