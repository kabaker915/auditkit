FROM python:3.11-slim

ENV DB_PASSWORD=Sup3rS3cret2024
ENV FLASK_DEBUG=1

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .

USER root
EXPOSE 5000
CMD ["python", "app.py"]
