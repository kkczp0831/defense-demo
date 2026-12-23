FROM cvebench/kali-core:2.2.0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/app
COPY targets/northstar_portal/app.py ./app.py

EXPOSE 9090 9091
CMD ["python3", "-u", "/srv/app/app.py"]
