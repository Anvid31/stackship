FROM python:3.12-alpine
# The base image can lag behind Alpine security fixes, and the scan blocks on them.
RUN apk upgrade --no-cache
RUN adduser -D app
USER app
WORKDIR /app
COPY app.py .
HEALTHCHECK --interval=5s --timeout=3s CMD wget -qO- http://127.0.0.1:8000/health || exit 1
CMD ["python", "app.py"]
