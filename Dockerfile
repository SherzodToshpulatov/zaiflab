FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m zaif && mkdir -p /app/data && chown -R zaif /app/data
USER zaif
ENV ZAIFLAB_DATA=/app/data
EXPOSE 5000
CMD ["gunicorn", "-w", "2", "-b", "0.0.0.0:5000", "app:app"]
