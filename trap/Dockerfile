FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin trap \
 && mkdir /data && chown trap:trap /data
COPY trap.py .
USER trap
EXPOSE 8080
CMD ["python", "trap.py"]
