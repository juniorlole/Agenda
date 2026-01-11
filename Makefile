build: install_dependencies migrate_db



install_dependencies:
	pip install pyOpenSSL
	pip install Werkzeug
	pip install django
	pip install -U django
	pip install argon2-cffi
	pip install django-extensions
	pip install django-defender
	pip install django-zxcvbn-password
	pip install django-cryptography
	pip install django-encrypted-model-fields
	pip install django-allauth
	pip install python-dotenv
	pip install boto3

migrate_db:
	python manage.py migrate || python3 manage.py migrate
	python manage.py migrate --run-syncdb || python3 manage.py migrate --run-syncdb

run_server:
	python manage.py runserver_plus --cert-file cert.pem --key-file key.pem || python3 manage.py runserver_plus --cert-file cert.pem --key-file key.pem