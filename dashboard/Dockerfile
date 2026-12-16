FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin dashboard \
 && mkdir /state && chown dashboard:dashboard /state
COPY app.py demo.py rapport.py ./
COPY static ./static
USER dashboard
EXPOSE 8080
CMD ["python", "app.py"]
