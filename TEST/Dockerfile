FROM python:latest

COPY app /app

WORKDIR /app

RUN python3 -m ensurepip && python3 -m pip install -r requirments.txt

CMD ["python3", "app.py"]