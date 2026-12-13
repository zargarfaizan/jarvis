# Jarvis local lab: a small app with labeled web weaknesses. Built and run
# only by `jarvis lab run flask-lab`, on an internal network with no
# internet access.
FROM python:3.12-slim
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt
COPY app.py /app/app.py
RUN useradd --create-home --uid 10002 lab
USER lab
WORKDIR /app
EXPOSE 8000
CMD ["python", "app.py"]
