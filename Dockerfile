FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements-central.txt .
RUN pip install --no-cache-dir -r requirements-central.txt
COPY . .
RUN useradd --create-home sentinel && mkdir -p /var/data && chown -R sentinel:sentinel /app /var/data
USER sentinel
EXPOSE 8000
CMD ["sh", "start.sh"]
