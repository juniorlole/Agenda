import base64
import uuid
from datetime import datetime

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.core.mail import send_mail
from django.forms import forms
from django.http import HttpResponseNotFound
from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth import get_user_model
from django.contrib.auth.models import auth
from django.urls import reverse

from djangoProject1 import settings
from .forms import EventForm, ResetPasswordForm, SignUpForm, SignInForm, EventContactForm, SearchForm, EmailForm, \
    AddContactForm, EventInvitationForm, ContactInvitationForm
from .models import Profile, Event, ContactInvitation, EventInvitation, Notification
from django.contrib.auth.decorators import login_required
import json
import hmac
import hashlib
import boto3

secret_key = settings.SECRET_KEY.encode('utf-8')  # the secret_key to compute the mac for datas
aws_access_key_id = settings.AWS_ACCESS_KEY_ID
aws_secret_access_key = settings.AWS_SECRET_ACCESS_KEY
encryption_pwd = settings.ENCRYPTION_PWD.encode('utf-8')

client = boto3.client('secretsmanager', region_name='us-west-1', aws_access_key_id=aws_access_key_id,
                      aws_secret_access_key=aws_secret_access_key)


def store_key(username: str):
    """
    Store the encrypted private key associated to a user and create its associated public key in pem form
    :param username: the username
    :return: the public key
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()

    # Convert the public key to PEM format
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Convert the private key to PEM format
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(encryption_pwd)
    )
    try:
        # Check if the secret exists
        client.describe_secret(SecretId=username)
    except client.exceptions.ResourceNotFoundException:
        # If it doesn't exist, create the secret to store
        client.create_secret(
            Name=username,
            SecretString=pem.decode('utf-8')
        )
    return public_pem


def get_private_key(username: str):
    """
    Retrieve the private key corresponding to a user
    :param username: the username of the user
    :return: a private key
    """
    # Read the PEM file
    response = client.get_secret_value(SecretId=username)
    data = response['SecretString']
    pem_data = data.encode('utf-8')

    # Deserialize the PEM file
    private_key = serialization.load_pem_private_key(pem_data, password=encryption_pwd)

    return private_key


def encrypt_with_public_key(public_key: rsa.RSAPublicKey, data) -> str:
    """
    Encrypt a data with a public key
    :param public_key: the public key
    :param data: the data
    :return: the encrypted data
    """
    encrypted_data = public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    # Encode the encrypted data as a base64 string
    return base64.b64encode(encrypted_data).decode('utf-8')


def decrypt_with_private_key(private_key: rsa.RSAPrivateKey, encrypted_data: str) -> str:
    """
    Decrypt an encrypted data with the private key that correspond to the public key that encrypted the data
    :param private_key: the private key
    :param encrypted_data: an encrypted data
    :return: the decrypted data
    """
    try:
        # Decode the encrypted data from a base64 string
        encrypted_data = base64.b64decode(encrypted_data)

        # Decrypt the data with the private key
        data = private_key.decrypt(
            encrypted_data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return data.decode('utf-8')
    except Exception:
        return None


def generate_symmetric_key():
    """
    Generate a symmetric key
    :return: the symmetric key
    """
    key = Fernet.generate_key()
    return key


def encrypt_symmetric_key(symmetric_key, public_key):
    """
    Encrypt a symmetric key
    :param public_key: the public key to use to encrypt the symmetric key
    :param symmetric_key: the symmetric key to encrypt
    :return: None
    """
    encrypted_key = public_key.encrypt(
        symmetric_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(encrypted_key).decode('utf-8')


def decrypt_symmetric_key(encrypted_key, private_key):
    """
    Decrypt the symmetric key
    :param encrypted_key: the symmetric key that has been encrypted
    :param private_key: the private key to decrypt
    :return: the symmetric key
    """
    try:
        encrypted_key = base64.b64decode(encrypted_key)
        symmetric_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return symmetric_key.decode('utf-8')
    except Exception:
        return None


User = get_user_model()


def home(request):
    """
    Display the home page
    :param request: the request
    :return: /
    """
    return render(request, 'home.html')


def signin(request):
    """
    POST : Get the form completed by the user and login
    GET : Display the sign in page
    :param request:the request
    :return:/
    """
    if request.method == 'POST':
        form = SignInForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            password = form.cleaned_data['password']
            user = authenticate(request, username=username, password=password)
            login(request, user)
            return redirect('calendar')
    else:
        form = SignInForm()
    return render(request, 'signin.html', {'form': form})


def signup(request):
    """
    POST : Create a new user and a new profile
    GET : Display the signup page
    :param request:the request
    :return:/
    """
    if request.method == 'POST':
        form = SignUpForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            passwd = form.cleaned_data['password']
            first_name = form.cleaned_data['first_name']
            last_name = form.cleaned_data['last_name']
            email = form.cleaned_data['email']
            public_key = store_key(username)
            user = User.objects.create_user(username=username,
                                            password=passwd,
                                            email=email,
                                            first_name=first_name,
                                            last_name=last_name)
            user.save()
            user_login = auth.authenticate(username=username,
                                           password=passwd)
            auth.login(request, user_login)
            key = generate_symmetric_key()
            # We encrypt the symmetric key with the public key
            encrypted_symmetric_key = encrypt_symmetric_key(key, load_pem_public_key(public_key))
            encrypted_keys = json.dumps({})
            contact_list = json.dumps([])
            symmetric_key = Fernet(key)
            mac_name = hmac.new(secret_key, username.encode('utf-8'), hashlib.sha256).hexdigest()
            mac_contact = hmac.new(secret_key, contact_list.encode('utf-8'), hashlib.sha256).hexdigest()

            new_profile = Profile.objects.create(user=user,
                                                 name=symmetric_key.encrypt(username.encode('utf-8')),
                                                 mac_name=mac_name,
                                                 public_key=public_key.decode('utf-8'),
                                                 contact=contact_list,
                                                 mac_contact=mac_contact,
                                                 symmetric_key=encrypted_symmetric_key,
                                                 encrypted_keys=encrypted_keys)
            new_profile.save()
            return redirect('calendar')
    else:
        form = SignUpForm()
    return render(request, "signup.html", {'form': form})


def logout_view(request):
    """
    Log out from the app
    :param request:the request
    :return:/
    """
    logout(request)
    return redirect('home')


def get_symmetric_key(encrypted_symmetric_key, private_key):
    """
    Decrypt the encrypted symmetric key with a private key
    :param encrypted_symmetric_key: the encrypted symmetric key
    :param private_key: the private key of the user
    :return: the symmetric key if not None
    """
    # Decrypt the encrypted symmetric key using the user's private key
    symmetric_key = decrypt_symmetric_key(encrypted_symmetric_key, private_key)
    if symmetric_key:
        symmetric_key = symmetric_key.encode("utf-8")
        # Deserialize the symmetric key
        symmetric_key = Fernet(symmetric_key)
        return symmetric_key


def get_owner_name(event, private_key):
    """
    Get the owner of the event and the symmetric key of the event
    :param event: the event
    :param private_key: the private key
    :return: the owner and the symmetric key if not None
    """
    symmetric_key = get_symmetric_key(event.symmetric_key, private_key)
    # Decrypt the owner of the event
    encrypted_owner = event.owner_name
    if symmetric_key:
        owner = symmetric_key.decrypt(encrypted_owner.encode('utf-8')).decode('utf-8')
        return owner, symmetric_key
    return None, None


def get_attendees_owner(user, event, private_key):
    """
    Get all the users that will attend the event
    :param user: the owner
    :param event: the event
    :param private_key: the private key of the owner
    :return: the list of the attendees
    """
    attending_contacts = []
    try:
        # All the contacts that already attend to the event
        mac_attendees = event.mac_attendees.encode('utf-8')
        new_mac_attendees = hmac.new(secret_key, event.attendees.encode('utf-8'), hashlib.sha256).hexdigest().encode(
            'utf-8')
        if mac_attendees != new_mac_attendees:
            raise ValueError("Invalid MAC for decrypted value")
        encrypted_attending_contacts = json.loads(event.attendees)
        symmetric_key = get_symmetric_key(event.symmetric_key, private_key)
        for encrypted_contact in encrypted_attending_contacts:
            attending_contacts.append(symmetric_key.decrypt(encrypted_contact.encode('utf-8')).decode("utf-8"))
    except ValueError:
        send_notification_corruption(user, event, "An event has been deleted because it has been corrupted")
    return attending_contacts


def get_contacts(profile, private_key):
    """
    Get the contact list of a user
    :param profile: the profile of the user
    :param private_key: the private key of the user
    :return: the contact list
    """
    encrypted_contact_list = json.loads(profile.contact)
    symmetric_key = get_symmetric_key(profile.symmetric_key, private_key)
    contact_list = []
    for contact in encrypted_contact_list:
        contact_list.append(symmetric_key.decrypt(contact.encode('utf-8')).decode("utf-8"))
    return contact_list


def get_invited_users(user, event, private_key):
    """
    Get all the users that have been sent an invitation to join the event
    :param user: the owner of the event
    :param event: the event
    :param private_key: the private key of the event
    :return: A list of all the users
    """
    all_invitations = EventInvitation.objects.all()
    invited_users = []
    for invitation in all_invitations:
        try:
            symmetric_key = get_symmetric_key(invitation.symmetric_key, private_key)
            if symmetric_key:
                event_id = decrypt_and_verify(symmetric_key, invitation.event_id,
                                              invitation.mac_event_id.encode('utf-8'))
                if event_id == str(event.id):
                    guest_id = decrypt_and_verify(symmetric_key, invitation.guest_id,
                                                  invitation.mac_guest_id.encode('utf-8'))
                    decrypt_and_verify(symmetric_key, invitation.owner_name, invitation.mac_owner_name.encode('utf-8'))
                    decrypt_and_verify(symmetric_key, invitation.event_title,
                                       invitation.mac_event_title.encode('utf-8'))
                    invited_users.append(guest_id)
        except ValueError:
            send_notification_corruption(user, invitation, "An invitation to an event that you sent has been corrupted,"
                                                           " it has been deleted")
    return invited_users


def get_invited_contacts(user, private_key):
    """
    Get all the contacts the user sent an invitation
    :param user: the user
    :param private_key: his private_key
    :return: all the invited users
    """
    all_invitations = ContactInvitation.objects.all()
    invited_users = []
    for invitation in all_invitations:
        try:
            symmetric_key = get_symmetric_key(invitation.symmetric_key, private_key)
            user_id = decrypt_and_verify(symmetric_key, invitation.user_id, invitation.mac_user_id.encode('utf-8'))
            if user_id == str(user.username):
                guest_id = decrypt_and_verify(symmetric_key, invitation.guest_id,
                                              invitation.mac_guest_id.encode('utf-8'))
                invited_users.append(guest_id)
        except ValueError:
            send_notification_corruption(user, invitation, "An invitation that you sent has been corrupted,"
                                                           " it has been deleted")
    return invited_users


def get_addable_event_users(request, event, private_key):
    """
    Get all the users that can be added to the event
    :param request: a request
    :param event: the event
    :param private_key: the owner's private key
    :return: the list of users that can be added
    """
    final_contact_list = []
    invited_contacts = get_invited_users(request.user, event, private_key)
    attending_contacts = get_attendees_owner(request.user, event, private_key)
    profile = get_object_or_404(Profile, user=request.user)
    contact_list = get_contacts(profile, private_key)
    # We add all the contacts that are not already invited or attendant
    for contact in contact_list:
        if contact not in invited_contacts and contact not in attending_contacts:
            final_contact_list.append(contact)
    # All the contacts that can be invited in the event
    return final_contact_list


def get_addable_contact_users(request, search_query, private_key):
    """
    Get all the users that can be added to the contact list and that match the search_query
    :param request: a request
    :param search_query: the search_query
    :param private_key: the user's private key
    :return: the list of users that can be added
    """
    all_usernames = []
    users = User.objects.all()
    for user in users:
        all_usernames.append(user.username)
    final_contact_list = []
    profile = get_object_or_404(Profile, user=request.user)
    # The contact_list of the user
    contact_list = get_contacts(profile, private_key)
    # All the users that already have been invited
    invited_contacts = get_invited_contacts(request.user, private_key)
    # The other users that the user can add (matching the search_query)
    for contact in all_usernames:
        if contact not in invited_contacts and contact not in contact_list and search_query in contact and contact != "admin" and contact != request.user.username:
            final_contact_list.append(contact)
    return final_contact_list


def decrypt_and_verify(symmetric_key, value, mac_value):
    """
    Decrypt a value with a symmetric key and verify it's MAC value to test it's integrity
    :param symmetric_key: the symmetric key
    :param value: the value to decrypt
    :param mac_value: the MAC value stored in the database associated to value
    :return: the decrypted value
    """
    decrypted_value = symmetric_key.decrypt(value.encode('utf-8')).decode("utf-8")
    new_mac_value = hmac.new(secret_key, decrypted_value.encode('utf-8'), hashlib.sha256).hexdigest().encode('utf-8')
    if new_mac_value != mac_value:
        raise ValueError("Invalid MAC for decrypted value")
    return decrypted_value


def send_notification_corruption(user, item_to_delete, msg):
    """
    Send a notification to the user to warn him that one his items has been corrupted and deleted
    :param user: the user
    :param item_to_delete: the item that has been corrupted
    :param msg: the message value
    :return: /
    """
    # We create notifications to warn the user that his event has been deleted because its corrupted
    profile = get_object_or_404(Profile, user=user)
    key = generate_symmetric_key()
    fernet = Fernet(key)
    public_key = profile.public_key.encode('utf-8')
    encrypted_key = encrypt_symmetric_key(key, load_pem_public_key(public_key))
    username = fernet.encrypt(user.username.encode('utf-8')).decode('utf-8')
    mac_user = hmac.new(secret_key, user.username.encode('utf-8'), hashlib.sha256).hexdigest()
    message = fernet.encrypt(msg.encode('utf-8')).decode('utf-8')
    mac_message = hmac.new(secret_key, msg.encode('utf-8'), hashlib.sha256).hexdigest()
    new_notif = Notification.objects.create(user=username,
                                            mac_user=mac_user,
                                            message=message,
                                            mac_message=mac_message,
                                            symmetric_key=encrypted_key)
    item_to_delete.delete()
    new_notif.save()


def decrypt_event(encrypted_event, symmetric_key, private_key, user):
    """
    Decrypt an encrypted event with a symmetric key
    :param encrypted_event: the encrypted event
    :param symmetric_key: the symmetric key
    :param private_key: the user's private key
    :param user: the user
    :return: the decrypted event
    """
    event = Event()
    try:
        attendees = get_attendees_owner(user, encrypted_event, private_key)
        event.id = encrypted_event.id

        event.title = decrypt_and_verify(symmetric_key, encrypted_event.title,
                                         encrypted_event.mac_title.encode('utf-8'))

        event.owner_name = decrypt_and_verify(symmetric_key, encrypted_event.owner_name,
                                              encrypted_event.mac_owner_name.encode('utf-8'))

        event.description = decrypt_and_verify(symmetric_key, encrypted_event.description,
                                               encrypted_event.mac_description.encode('utf-8'))

        event.location = decrypt_and_verify(symmetric_key, encrypted_event.location,
                                            encrypted_event.mac_location.encode('utf-8'))

        begin_datetime_str = decrypt_and_verify(symmetric_key, encrypted_event.begintime,
                                                encrypted_event.mac_begintime.encode('utf-8'))
        event.begintime = datetime.strptime(begin_datetime_str, "%Y-%m-%d %H:%M:%S")

        end_datetime_str = decrypt_and_verify(symmetric_key, encrypted_event.endtime,
                                              encrypted_event.mac_endtime.encode('utf-8'))
        event.endtime = datetime.strptime(end_datetime_str, "%Y-%m-%d %H:%M:%S")
        event.attendees = attendees
    except ValueError:
        # We create notifications to warn the user that his event has been deleted because its corrupted
        send_notification_corruption(user, encrypted_event, "An event has been deleted because it has been corrupted")
    return event


def get_invited_event(user, encrypted_keys, event, private_key):
    """
    Get the events where the user has been invited
    :param user: the user
    :param encrypted_keys: the lis of encrypted keys in the event
    :param event: the event
    :param private_key: the private key of the user
    :return: a decrypted event
    """
    for k, v in encrypted_keys.items():
        decrypted_key = decrypt_with_private_key(private_key, k)
        if decrypted_key == user.username:
            encrypted_attendees = json.loads(event.attendees)
            private_key = get_private_key(user.username)
            symmetric_key = get_symmetric_key(v, private_key)
            if symmetric_key:
                decrypted_event = Event()
                decrypted_event.id = event.id
                decrypted_event.owner_name = symmetric_key.decrypt(event.owner_name.encode('utf-8')).decode('utf-8')
                decrypted_event.title = symmetric_key.decrypt(event.title.encode('utf-8')).decode('utf-8')
                decrypted_event.location = symmetric_key.decrypt(event.location.encode('utf-8')).decode('utf-8')
                decrypted_event.description = symmetric_key.decrypt(event.description.encode('utf-8')).decode('utf-8')
                begin_datetime_str = symmetric_key.decrypt(event.begintime.encode('utf-8')).decode("utf-8")
                decrypted_event.begintime = datetime.strptime(begin_datetime_str, "%Y-%m-%d %H:%M:%S")
                end_datetime_str = symmetric_key.decrypt(event.endtime.encode('utf-8')).decode("utf-8")
                decrypted_event.endtime = datetime.strptime(end_datetime_str, "%Y-%m-%d %H:%M:%S")
                attendees = []
                for encrypted_contact in encrypted_attendees:
                    attendees.append(symmetric_key.decrypt(encrypted_contact.encode('utf-8')).decode("utf-8"))
                decrypted_event.attendees = attendees
                return decrypted_event


def delete_contact_event_attendee(symmetric_key, encrypted_attendees, username):
    """
    Delete username in the list of attendees
    :param symmetric_key: a symmetric key
    :param encrypted_attendees: the encrypted attendees
    :param username: the username
    :return: the list of attendees
    """
    attendees = encrypted_attendees
    for i in range(len(attendees)):
        if symmetric_key.decrypt(attendees[i].encode('utf-8')).decode('utf-8') == username:
            del attendees[i]
            break
    return attendees


def delete_contact_contact_list(symmetric_key, encrypted_contact_list, username):
    """
    Delete username in the contact list
    :param symmetric_key: the symmetric_key
    :param encrypted_contact_list: the encrypted contact list
    :param username: the username
    :return: the contact list without username
    """
    contact_list = encrypted_contact_list
    for i in range(len(contact_list)):
        if symmetric_key.decrypt(contact_list[i].encode('utf-8')).decode('utf-8') == username:
            del contact_list[i]
            break
    return contact_list


def get_invited_events(user, owner_name, private_key):
    """
    Get all the event that the user attends
    :param owner_name: the owner of the events we search
    :param user: the user
    :param private_key: his private key
    :return: the invited events
    """
    event_invited = []
    all_events = Event.objects.all()
    for event in all_events:
        encrypted_keys = json.loads(event.encrypted_keys)
        decrypted_event = get_invited_event(user, encrypted_keys, event, private_key)
        if decrypted_event and decrypted_event.owner_name == owner_name:
            event_invited.append(event)
    return event_invited


def get_symmetric_key_profile(user, profile, private_key):
    """
    Get the symmetric of a user
    :param user:
    :param profile:
    :param private_key:
    :return:
    """
    encrypted_keys = json.loads(profile.encrypted_keys)
    for k, v in encrypted_keys.items():
        decrypted_username = decrypt_with_private_key(private_key, k)
        if decrypted_username == user.username:
            symmetric_key = get_symmetric_key(v, private_key)
            if symmetric_key:
                del encrypted_keys[k]
                profile.encrypted_keys = json.dumps(encrypted_keys)
                profile.save()
                return symmetric_key


def delete_contact(user, username, private_key):
    """
    Delete the 2 users in each other contact_list
    :param user: the first user
    :param username: the username of the second user
    :param private_key: the private key of the first user
    :return: True if the contacts has been deleted
    """
    profile1 = get_object_or_404(Profile, user=user)
    user2 = get_object_or_404(User, username=username)
    private_key_user2 = get_private_key(username)
    profile2 = get_object_or_404(Profile, user=user2)
    symmetric_key_1 = get_symmetric_key(profile1.symmetric_key, private_key)
    symmetric_key_2 = get_symmetric_key_profile(user, profile2, private_key)
    attended_events_1 = get_invited_events(user, username, private_key)  # the events user attends
    attended_events_2 = get_invited_events(user2, user.username, private_key_user2)  # the events user2 attends
    # We delete user in all the event he attends which user2 is the owner
    for event in attended_events_1:
        symmetric_key = get_symmetric_key_profile(user, event, private_key)
        if symmetric_key:
            event.attendees = json.dumps(delete_contact_event_attendee(symmetric_key, json.loads(event.attendees), user.username))
            event.save()
    # We delete user2 in all the event he attends which user is the owner
    for event in attended_events_2:
        symmetric_key = get_symmetric_key_profile(user2, event, private_key)
        if symmetric_key:
            event.attendees = json.dumps(delete_contact_event_attendee(symmetric_key, json.loads(event.attendees), username))
            event.save()

    if symmetric_key_1 and symmetric_key_2:
        new_contact_list1 = delete_contact_contact_list(symmetric_key_1, json.loads(profile1.contact), username)
        new_contact_list2 = delete_contact_contact_list(symmetric_key_2, json.loads(profile2.contact), user.username)
        profile1.contact = json.dumps(new_contact_list1)
        profile2.contact = json.dumps(new_contact_list2)
        profile1.save()
        profile2.save()
        return True
    return False


@login_required(login_url='signin')
def calendar(request):
    """
    Display the agenda of the user
    :param request: the request
    :return: /
    """
    private_key = get_private_key(request.user.username)
    if request.method == 'POST':
        username = request.POST['username']
        delete_contact(request.user, username, private_key)
        return redirect(request.path)
    else:
        # Private key used to decrypt symmetric keys
        owned_events = []
        event_invited = []
        all_events = Event.objects.all()
        for event in all_events:
            owner, symmetric_key = get_owner_name(event, private_key)
            if owner == request.user.username:
                # If it does, then the user is the owner of the event
                event_owner = decrypt_event(event, symmetric_key, private_key, request.user)
                owned_events.append(event_owner)
            else:
                encrypted_keys = json.loads(event.encrypted_keys)
                decrypted_event = get_invited_event(request.user, encrypted_keys, event, private_key)
                if decrypted_event:
                    event_invited.append(decrypted_event)
        profile = get_object_or_404(Profile, user=request.user)
        contact_list = get_contacts(profile, private_key)
        return render(request, 'calendar.html', {'owned_events': owned_events, 'attended_events': event_invited,
                                                 'contact_list': contact_list})


@login_required(login_url='signin')
def create_event(request):
    """
    POST : Will create an event, encrypt it and store it
    GET :Display a form for the creation of the event
    :param request: the request
    :return: a response
    """
    if request.method == 'POST':
        form = EventForm(request.POST)
        if form.is_valid():
            key = generate_symmetric_key()
            symmetric_key = Fernet(key)
            # We encrypt the data and compute their MAC value
            title = symmetric_key.encrypt(form.cleaned_data['title'].encode('utf-8')).decode('utf-8')
            mac_title = hmac.new(secret_key, form.cleaned_data['title'].encode('utf-8'), hashlib.sha256).hexdigest()

            owner = symmetric_key.encrypt(request.user.username.encode('utf-8')).decode('utf-8')
            mac_owner_name = hmac.new(secret_key, request.user.username.encode('utf-8'), hashlib.sha256).hexdigest()

            begin = form.cleaned_data['begin']
            begin_str = symmetric_key.encrypt(begin.strftime("%Y-%m-%d %H:%M:%S").encode('utf-8')).decode('utf-8')
            mac_begintime = hmac.new(secret_key, begin.strftime("%Y-%m-%d %H:%M:%S").encode('utf-8'),
                                     hashlib.sha256).hexdigest()

            end = form.cleaned_data['end']
            end_str = symmetric_key.encrypt(end.strftime("%Y-%m-%d %H:%M:%S").encode('utf-8')).decode('utf-8')
            mac_endtime = hmac.new(secret_key, end.strftime("%Y-%m-%d %H:%M:%S").encode('utf-8'),
                                   hashlib.sha256).hexdigest()

            location = symmetric_key.encrypt(form.cleaned_data['location'].encode('utf-8')).decode('utf-8')
            mac_location = hmac.new(secret_key, form.cleaned_data['location'].encode('utf-8'),
                                    hashlib.sha256).hexdigest()

            description = symmetric_key.encrypt(form.cleaned_data['description'].encode('utf-8')).decode('utf-8')
            mac_description = hmac.new(secret_key, form.cleaned_data['description'].encode('utf-8'),
                                       hashlib.sha256).hexdigest()

            encrypted_keys = json.dumps({})
            attendees = json.dumps([])
            mac_attendees = hmac.new(secret_key, attendees.encode('utf-8'), hashlib.sha256).hexdigest()
            profile = Profile.objects.get(user=request.user)
            public_key = profile.public_key.encode('utf-8')
            # We encrypt the symmetric key
            encrypted_symmetric_key = encrypt_symmetric_key(key, load_pem_public_key(public_key))
            # We create the event
            new_event = Event.objects.create(title=title, mac_title=mac_title, owner_name=owner,
                                             mac_owner_name=mac_owner_name, begintime=begin_str,
                                             mac_begintime=mac_begintime, endtime=end_str, mac_endtime=mac_endtime,
                                             location=location, mac_location=mac_location,
                                             description=description, mac_description=mac_description,
                                             attendees=attendees, mac_attendees=mac_attendees,
                                             symmetric_key=encrypted_symmetric_key, encrypted_keys=encrypted_keys)
            new_event.save()
            return redirect('calendar')
    else:
        form = EventForm()
    return render(request, "event.html", {'form': form})


def delete_event(event, private_key):
    """
    Delete an event and every event invitations associated
    :param event:
    :param private_key:
    :return:
    """
    # We have to search every event_invitation that has been sent for the event
    all_event_invitation = EventInvitation.objects.all()
    for event_invitation in all_event_invitation:
        symmetric_key = get_symmetric_key(event_invitation.symmetric_key, private_key)
        if symmetric_key:
            event_id = symmetric_key.decrypt(event_invitation.event_id).decode('utf-8')
            if str(event.id) == event_id:
                event_invitation.delete()
    event.delete()


@login_required(login_url='signin')
def event_detail(request, event_id):
    """
    POST: Send an invitation to the event to another user or delete the event
    GET: Display all the details of the event
    :param request: the request
    :param event_id: the id of the event
    :return: a response
    """
    encrypted_event = get_object_or_404(Event, id=event_id)
    private_key = get_private_key(request.user.username)
    owner_name, symmetric_key_event = get_owner_name(encrypted_event, private_key)
    if request.user.username != owner_name:
        return render(request, 'permission_error.html', {'message': 'You are not the owner of this event.'})
    event = decrypt_event(encrypted_event, symmetric_key_event, private_key, request.user)
    contact_list = get_addable_event_users(request, encrypted_event, private_key)
    if request.method == 'POST':
        if request.POST['form_id'] == "add":
            form = EventContactForm(request.POST, contact_list=contact_list, event_id=event_id)
            # We invite a contact in the event
            if form.is_valid():
                for user in form.cleaned_data['contact_list']:
                    user_to_add = get_object_or_404(User, username=user)
                    # We get the guest and the owner of the encrypted_event
                    guest = get_object_or_404(Profile, user=user_to_add)
                    owner = get_object_or_404(Profile, user=request.user)
                    # We get the public keys of the 2 users
                    owner_public_key = owner.public_key.encode('utf-8')
                    guest_public_key = guest.public_key.encode('utf-8')
                    key = generate_symmetric_key()
                    # We encrypt the symmetric key with each public_key
                    encrypted_symmetric_key_owner = encrypt_symmetric_key(key, load_pem_public_key(owner_public_key))
                    encrypted_symmetric_key_guest = encrypt_symmetric_key(key, load_pem_public_key(guest_public_key))
                    symmetric_key = Fernet(key)
                    mac_event_id = hmac.new(secret_key, str(event_id).encode('utf-8'), hashlib.sha256).hexdigest()
                    mac_guest_id = hmac.new(secret_key, user.encode('utf-8'), hashlib.sha256).hexdigest()
                    mac_event_title = hmac.new(secret_key, event.title.encode('utf-8'), hashlib.sha256).hexdigest()
                    mac_owner_name = hmac.new(secret_key, event.owner_name.encode('utf-8'), hashlib.sha256).hexdigest()
                    # We encrypt datas with the symmetric key
                    encrypted_event_id = symmetric_key.encrypt(str(event_id).encode('utf-8')).decode('utf-8')
                    encrypted_guest_name = symmetric_key.encrypt(user.encode('utf-8')).decode('utf-8')
                    encrypted_event_title = symmetric_key.encrypt(event.title.encode('utf-8')).decode('utf-8')
                    encrypted_owner_name = symmetric_key.encrypt(event.owner_name.encode('utf-8')).decode('utf-8')
                    new_event_invitation = EventInvitation.objects.create(event_id=encrypted_event_id,
                                                                          mac_event_id=mac_event_id,
                                                                          guest_id=encrypted_guest_name,
                                                                          mac_guest_id=mac_guest_id,
                                                                          owner_name=encrypted_owner_name,
                                                                          mac_owner_name=mac_owner_name,
                                                                          event_title=encrypted_event_title,
                                                                          mac_event_title=mac_event_title,
                                                                          symmetric_key=encrypted_symmetric_key_owner,
                                                                          symmetric_key_guest=encrypted_symmetric_key_guest)
                    new_event_invitation.save()
                return redirect(request.path)
        else:
            # We delete the event
            delete_event(encrypted_event, private_key)
            return redirect('calendar')
    else:
        form = EventContactForm(contact_list=contact_list, event_id=event_id)
    return render(request, 'event_detail.html', {'form': form, 'event': event})


@login_required(login_url='signin')
def modify_event(request, event_id):
    """
    POST: Modify an event
    GET: Display the fields to modify the event
    :param request: the request
    :param event_id: the event_id
    :return: a response
    """
    encrypted_event = get_object_or_404(Event, id=event_id)
    private_key = get_private_key(request.user.username)
    owner_name, symmetric_key_event = get_owner_name(encrypted_event, private_key)
    event = decrypt_event(encrypted_event, symmetric_key_event, private_key, request.user)
    if request.user.username != owner_name:
        return render(request, 'permission_error.html', {'message': 'You are not the owner of this event.'})
    if request.method == 'POST':
        form = EventForm(request.POST)
        if form.is_valid():
            encrypted_event.title = symmetric_key_event.encrypt(form.cleaned_data['title'].encode('utf-8')).decode(
                'utf-8')
            encrypted_event.mac_title = hmac.new(secret_key, form.cleaned_data['title'].encode('utf-8'),
                                                 hashlib.sha256).hexdigest()
            encrypted_event.owner_name = symmetric_key_event.encrypt(request.user.username.encode('utf-8')).decode(
                'utf-8')
            encrypted_event.mac_owner_name = hmac.new(secret_key, request.user.username.encode('utf-8'),
                                                      hashlib.sha256).hexdigest()
            begin = form.cleaned_data['begin']
            encrypted_event.begintime = symmetric_key_event.encrypt(
                begin.strftime("%Y-%m-%d %H:%M:%S").encode('utf-8')).decode('utf-8')
            encrypted_event.mac_begintime = hmac.new(secret_key, begin.strftime("%Y-%m-%d %H:%M:%S").encode('utf-8'),
                                                     hashlib.sha256).hexdigest()
            end = form.cleaned_data['end']
            encrypted_event.endtime = symmetric_key_event.encrypt(
                end.strftime("%Y-%m-%d %H:%M:%S").encode('utf-8')).decode('utf-8')
            encrypted_event.mac_endtime = hmac.new(secret_key, end.strftime("%Y-%m-%d %H:%M:%S").encode('utf-8'),
                                                   hashlib.sha256).hexdigest()
            encrypted_event.location = symmetric_key_event.encrypt(
                form.cleaned_data['location'].encode('utf-8')).decode('utf-8')
            encrypted_event.mac_location = hmac.new(secret_key, form.cleaned_data['location'].encode('utf-8'),
                                                    hashlib.sha256).hexdigest()
            encrypted_event.description = symmetric_key_event.encrypt(
                form.cleaned_data['description'].encode('utf-8')).decode('utf-8')
            encrypted_event.mac_description = hmac.new(secret_key, form.cleaned_data['description'].encode('utf-8'),
                                                       hashlib.sha256).hexdigest()
            encrypted_event.save()
            return redirect('event_detail', event_id=event_id)
    else:
        begin = datetime.strptime(str(event.begintime), '%Y-%m-%d %H:%M:%S')
        begin_string = begin.strftime('%Y-%m-%d %H:%M:%S')
        end = datetime.strptime(str(event.endtime), '%Y-%m-%d %H:%M:%S')
        end_string = end.strftime('%Y-%m-%d %H:%M:%S')
        form = EventForm(initial={"title": event.title, "begin": begin_string, "end": end_string,
                                  "location": event.location, "description": event.description})
    return render(request, "event.html", {'form': form})


@login_required(login_url='signin')
def event_detail_guest(request, event_id):
    """
    Display the event details for a guest
    :param request: the request
    :param event_id: the event id
    :return: a response
    """
    event = get_object_or_404(Event, pk=event_id)
    encrypted_keys = json.loads(event.encrypted_keys)
    private_key = get_private_key(request.user.username)
    decrypted_event = get_invited_event(request.user, encrypted_keys, event, private_key)
    if decrypted_event:
        return render(request, 'event_detail_guest.html', {'event': decrypted_event})
    else:
        return render(request, 'permission_error.html', {'message': 'You don\'t have access to this event.'})


@login_required(login_url='signin')
def add_contact(request):
    """
    Send a contact invitation to a user
    :param request: the request
    :return: a response
    """
    private_key = get_private_key(request.user.username)
    if request.method == 'POST':
        form1 = SearchForm()
        # We deserialize the username stored from the GET request
        usernames_serialized = request.session['users']
        usernames = json.loads(usernames_serialized)
        users = User.objects.filter(username__in=usernames)
        form2 = AddContactForm(request.POST, user=request.user, contact_list=users)
        if form2.is_valid():
            # We send an invitation to all the users that have been selected
            for user in form2.cleaned_data['contact_list']:
                user_to_add = get_object_or_404(User, username=user)
                # We get the guest and the user that initiate the invitation
                guest = get_object_or_404(Profile, user=user_to_add)
                owner = get_object_or_404(Profile, user=request.user)
                # We get the public keys of the 2 users
                owner_public_key = owner.public_key.encode('utf-8')
                guest_public_key = guest.public_key.encode('utf-8')
                key = generate_symmetric_key()
                # We encrypt the symmetric key with each public_key
                encrypted_symmetric_key_owner = encrypt_symmetric_key(key, load_pem_public_key(owner_public_key))
                encrypted_symmetric_key_guest = encrypt_symmetric_key(key, load_pem_public_key(guest_public_key))
                symmetric_key = Fernet(key)
                # We encrypt datas with the symmetric key and compute MAC values
                mac_guest_id = hmac.new(secret_key, user.encode('utf-8'), hashlib.sha256).hexdigest()
                mac_user_id = hmac.new(secret_key, request.user.username.encode('utf-8'), hashlib.sha256).hexdigest()
                encrypted_user_name = symmetric_key.encrypt(request.user.username.encode('utf-8')).decode('utf-8')
                encrypted_guest_name = symmetric_key.encrypt(user.encode('utf-8')).decode('utf-8')
                new_contact_invitation = ContactInvitation.objects.create(user_id=encrypted_user_name,
                                                                          mac_user_id=mac_user_id,
                                                                          guest_id=encrypted_guest_name,
                                                                          mac_guest_id=mac_guest_id,
                                                                          symmetric_key=encrypted_symmetric_key_owner,
                                                                          symmetric_key_guest=encrypted_symmetric_key_guest)
                new_contact_invitation.save()
            return redirect(request.path)
    else:
        form1 = SearchForm(request.GET)
        search_query = ''
        if form1.is_valid():
            search_query = request.GET.get('search', '')
        # The other users that the user can add (matching the search_query)
        users = get_addable_contact_users(request, search_query, private_key)
        usernames_serialized = json.dumps(users)
        request.session['users'] = usernames_serialized
        form2 = AddContactForm(user=request.user, contact_list=users)
    return render(request, 'contact.html', {'form1': form1, 'form2': form2})


def reset_password(request):
    """
    Send a mail to the user that make the request
    :param request: the request
    :return: a response
    """
    if request.method == 'POST':
        form = EmailForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data['email']
            user = get_object_or_404(User, email=email)
            token_generator = PasswordResetTokenGenerator()
            token = token_generator.make_token(user)
            profile = get_object_or_404(Profile, user=user)
            profile.reset_password_token = token
            profile.save()
            reset_link = request.build_absolute_uri(reverse('reset-password-confirm', kwargs={'token': token}))
            send_mail(
                'Reset your password',
                f'Click here to reset your password: {reset_link}',
                'from@example.com',
                [email],
                fail_silently=False,
            )
            return render(request, 'password_reset_done.html')
    else:
        form = EmailForm()
    return render(request, 'password_reset.html', {'form': form})


def reset_password_confirm(request, token):
    """
    Confirm the reset of a password
    :param request: the request
    :param token: the token to reset the password
    :return:
    """
    if request.method == 'POST':
        form = ResetPasswordForm(request.POST)
        if form.is_valid():
            password = form.cleaned_data['password']
            token = form.cleaned_data['token']
            print(token)
            user = get_object_or_404(Profile, reset_password_token=token).user
            user.set_password(password)
            user.reset_password_token = ''
            user.save()
            return redirect('signin')
    else:
        form = ResetPasswordForm(initial={'token': token})
    return render(request, 'reset_confirmation.html', {'form': form})


def decrypt_event_invitations(user, private_key):
    """
    Decrypt and verify the event invitations of a user
    :param user: the user
    :param private_key: his private key
    :return: a list of decrypted invitations
    """
    event_invitations = EventInvitation.objects.all()
    invitations = []
    for invitation in event_invitations:
        symmetric_key = get_symmetric_key(invitation.symmetric_key_guest, private_key)
        if symmetric_key:
            try:
                guest_name = decrypt_and_verify(symmetric_key, invitation.guest_id,
                                                invitation.mac_guest_id.encode('utf-8'))
                if guest_name == user.username:
                    invit = EventInvitation()
                    invit.guest_id = guest_name
                    invit.event_id = uuid.UUID(decrypt_and_verify(symmetric_key, invitation.event_id,
                                                                  invitation.mac_event_id.encode('utf-8')))
                    invit.owner_name = decrypt_and_verify(symmetric_key, invitation.owner_name,
                                                          invitation.mac_owner_name.encode('utf-8'))
                    invit.event_title = decrypt_and_verify(symmetric_key, invitation.event_title,
                                                           invitation.mac_event_title.encode('utf-8'))
                    invitations.append(invit)
            except ValueError:
                send_notification_corruption(user, invitation, "An event invitation has been deleted because"
                                                               " it has been corrupted")
    return invitations


def decrypt_contact_invitations(user, private_key):
    """
    Decrypt and verify the contact invitations of a user
    :param user: the user
    :param private_key: his private key
    :return: a list of decrypted contact invitations
    """
    contact_invitations = ContactInvitation.objects.all()
    invitations = []
    for invitation in contact_invitations:
        symmetric_key = get_symmetric_key(invitation.symmetric_key_guest, private_key)
        if symmetric_key:
            try:
                guest_name = decrypt_and_verify(symmetric_key, invitation.guest_id,
                                                invitation.mac_guest_id.encode('utf-8'))
                if guest_name == user.username:
                    invit = ContactInvitation()
                    invit.guest_id = guest_name
                    invit.user_id = decrypt_and_verify(symmetric_key, invitation.user_id,
                                                       invitation.mac_user_id.encode('utf-8'))
                    invitations.append(invit)
            except ValueError:
                send_notification_corruption(user, invitation, "An invitation request has been deleted because it has"
                                                               " been corrupted")
    return invitations


def decrypt_notifications(usern, private_key):
    """
    Decrypt and verify the notifications of a user
    :param usern: the user
    :param private_key: his private_key
    :return: a list of decrypted notifications of the user
    """
    encrypted_notifications = Notification.objects.all()
    notifications = []
    for notification in encrypted_notifications:
        symmetric_key = get_symmetric_key(notification.symmetric_key, private_key)
        if symmetric_key:
            try:
                user = decrypt_and_verify(symmetric_key, notification.user,
                                          notification.mac_user.encode('utf-8'))
                if user == usern.username:
                    notif = Notification()
                    notif.id = notification.id
                    notif.user = user
                    notif.message = decrypt_and_verify(symmetric_key, notification.message,
                                                       notification.mac_message.encode('utf-8'))
                    notifications.append(notif)
            except ValueError:
                # We create notifications to warn the user that his event has been deleted because its corrupted
                send_notification_corruption(usern, notification, "A notification has been deleted because it has been"
                                                                  "corrupted")

    return notifications


def get_event_invitation(event, user, private_key):
    """
    Get the event invitation corresponding to an event id and a guest name
    :param event: the event
    :param user: the user
    :param private_key: his private key
    :return: the corresponding invitation
    """
    encrypted_event_invitations = EventInvitation.objects.all()
    for invitation in encrypted_event_invitations:
        try:
            symmetric_key = get_symmetric_key(invitation.symmetric_key_guest, private_key)
            if symmetric_key:
                guest_name = decrypt_and_verify(symmetric_key, invitation.guest_id,
                                                invitation.mac_guest_id.encode('utf-8'))
                event_id = uuid.UUID(decrypt_and_verify(symmetric_key, invitation.event_id,
                                                        invitation.mac_event_id.encode('utf-8')))
                owner_name = decrypt_and_verify(symmetric_key, invitation.owner_name,
                                                invitation.mac_owner_name.encode('utf-8'))
                decrypt_and_verify(symmetric_key, invitation.event_title, invitation.mac_event_title.encode('utf-8'))
                if event_id == event.id and user.username == guest_name:
                    invitation.owner_name = owner_name
                    return invitation
        except ValueError:
            send_notification_corruption(user, invitation, "An event invitation has been corrupted"
                                                           " so it has been deleted")
    return HttpResponseNotFound()


def accept_event_invitation(event, user, private_key):
    """
    Accept an event invitation
    :param event: the event
    :param user: the user that accept
    :param private_key:
    :return: /
    """
    # Accept the event invitation
    event_invitation = get_event_invitation(event, user, private_key)
    owner_name = event_invitation.owner_name
    # We add the user to the list of attendees and we add his encrypted symmetric key to the list
    # We take the private_key of the owner of the event we decrypt the symmetric key then we encrypt it
    # with the added user's public key
    added_user_profile = get_object_or_404(Profile, user=user)
    owner_private_key = get_private_key(owner_name)

    # We retrieve the symmetric key of the event
    symmetric_key = get_symmetric_key(event.symmetric_key, owner_private_key)
    key = decrypt_symmetric_key(event.symmetric_key, owner_private_key)

    # We encrypt the symmetric key with the added user public key
    added_user_public_key = added_user_profile.public_key.encode('utf-8')
    encrypted_symmetric_key_guest = encrypt_symmetric_key(key.encode('utf-8'),
                                                          load_pem_public_key(added_user_public_key))
    encrypted_keys = json.loads(event.encrypted_keys)
    encrypted_username = encrypt_with_public_key(load_pem_public_key(added_user_public_key),
                                                 user.username.encode('utf-8'))

    # We add the encrypted_symmetric_key of the added user in the event
    encrypted_keys[encrypted_username] = encrypted_symmetric_key_guest
    event.encrypted_keys = json.dumps(encrypted_keys)

    # We add the user in the list of attendants and update the mac_value
    encrypted_event_username = symmetric_key.encrypt(user.username.encode('utf-8')).decode('utf-8')
    attendees = json.loads(event.attendees)
    attendees.append(encrypted_event_username)
    event.attendees = json.dumps(attendees)
    mac_attendees = hmac.new(secret_key, event.attendees.encode('utf-8'), hashlib.sha256).hexdigest()
    event.mac_attendees = mac_attendees
    event.save()
    event_invitation.delete()


def refuse_event_invitation(event_id, user, private_key):
    """
    Refuse an event invitation
    :param event_id: the event_id
    :param user: the user
    :param private_key: the private key
    :return: /
    """
    event_invitation = get_event_invitation(event_id, user, private_key)
    event_invitation.delete()


def get_contact_invitation(guest, user, private_key):
    """
    Get a contact invitation
    :param guest: the user who receive the invitation
    :param user: the user who send an invitation
    :param private_key: the private key
    :return: the contact invitation
    """
    encrypted_contact_invitations = ContactInvitation.objects.all()
    for invitation in encrypted_contact_invitations:
        try:
            symmetric_key = get_symmetric_key(invitation.symmetric_key_guest, private_key)
            guest_name = decrypt_and_verify(symmetric_key, invitation.guest_id, invitation.mac_guest_id.encode('utf-8'))
            user_name = decrypt_and_verify(symmetric_key, invitation.user_id, invitation.mac_user_id.encode('utf-8'))
            if guest.username == guest_name and user.username == user_name:
                return invitation
        except ValueError:
            send_notification_corruption(guest, invitation, "A contact invitation has been deleted because"
                                                            " it has been corrupted")
            send_notification_corruption(user, invitation, "A contact invitation has been deleted because"
                                                           " it has been corrupted")
    return HttpResponseNotFound()


def accept_contact_invitation(user, request_user):
    """
    Accept a contact invitation
    :param user: the user that sent the invitation
    :param request_user: the user that received an invitation
    :return: /
    """
    profile1 = get_object_or_404(Profile, user=user)
    user_symmetric_key = decrypt_symmetric_key(profile1.symmetric_key, get_private_key(user.username))
    profile2 = get_object_or_404(Profile, user=request_user)
    guest_symmetric_key = decrypt_symmetric_key(profile2.symmetric_key,
                                                get_private_key(request_user.username))

    # We encrypt the 2 symmetric keys to store it in each profile
    user_public_key = profile1.public_key.encode('utf-8')
    guest_public_key = profile2.public_key.encode('utf-8')
    encrypted_symmetric_key_guest = encrypt_symmetric_key(guest_symmetric_key.encode('utf-8'),
                                                          load_pem_public_key(user_public_key))
    encrypted_symmetric_key_user = encrypt_symmetric_key(user_symmetric_key.encode('utf-8'),
                                                         load_pem_public_key(guest_public_key))

    # We store the encrypted keys in each profile
    encrypted_keys_user = json.loads(profile1.encrypted_keys)
    encrypted_keys_guest = json.loads(profile2.encrypted_keys)
    encrypted_user_username = encrypt_with_public_key(load_pem_public_key(user_public_key),
                                                      user.username.encode('utf-8'))
    encrypted_guest_username = encrypt_with_public_key(load_pem_public_key(guest_public_key),
                                                       request_user.username.encode('utf-8'))
    encrypted_keys_user[encrypted_guest_username] = encrypted_symmetric_key_user
    encrypted_keys_guest[encrypted_user_username] = encrypted_symmetric_key_guest
    profile1.encrypted_keys = json.dumps(encrypted_keys_user)
    profile2.encrypted_keys = json.dumps(encrypted_keys_guest)

    # We store the name of each user in each profile contact list
    encrypted_user_contacts = json.loads(profile1.contact)
    encrypted_guest_contacts = json.loads(profile2.contact)
    symmetric_user = Fernet(user_symmetric_key.encode('utf-8'))
    symmetric_guest = Fernet(guest_symmetric_key.encode('utf-8'))
    encrypted_user_contacts.append(
        symmetric_user.encrypt(request_user.username.encode('utf-8')).decode('utf-8'))
    encrypted_guest_contacts.append(
        symmetric_guest.encrypt(user.username.encode('utf-8')).decode('utf-8'))

    # We store the contact lists
    profile1.contact = json.dumps(encrypted_user_contacts)
    profile2.contact = json.dumps(encrypted_guest_contacts)
    key = generate_symmetric_key()

    # We encrypt the symmetric key with each public_key for the notifications
    encrypted_symmetric_key_owner = encrypt_symmetric_key(key, load_pem_public_key(user_public_key))
    encrypted_symmetric_key_guest = encrypt_symmetric_key(key, load_pem_public_key(guest_public_key))
    symmetric_key = Fernet(key)

    # We create notifications to warn the users that they are now friends
    msg_user = request_user.username + " has been added in your contact list"
    message_user = symmetric_key.encrypt(
        (request_user.username + " has been added in your contact list").encode('utf-8')).decode('utf-8')
    mac_message_user = hmac.new(secret_key, msg_user.encode('utf-8'), hashlib.sha256).hexdigest()

    msg_guest = user.username + " has been added in your contact list"
    message_guest = symmetric_key.encrypt(
        (user.username + " has been added in your contact list").encode('utf-8')).decode('utf-8')
    mac_message_guest = hmac.new(secret_key, msg_guest.encode('utf-8'), hashlib.sha256).hexdigest()

    guest_username = symmetric_key.encrypt(request_user.username.encode('utf-8')).decode('utf-8')
    mac_guest = hmac.new(secret_key, request_user.username.encode('utf-8'), hashlib.sha256).hexdigest()
    user_username = symmetric_key.encrypt(user.username.encode('utf-8')).decode('utf-8')
    mac_user = hmac.new(secret_key, user.username.encode('utf-8'), hashlib.sha256).hexdigest()
    new_notif1 = Notification.objects.create(user=user_username,
                                             mac_user=mac_user,
                                             message=message_user,
                                             mac_message=mac_message_user,
                                             symmetric_key=encrypted_symmetric_key_owner)
    new_notif2 = Notification.objects.create(user=guest_username,
                                             mac_user=mac_guest,
                                             message=message_guest,
                                             mac_message=mac_message_guest,
                                             symmetric_key=encrypted_symmetric_key_guest)
    profile1.save()
    profile2.save()
    new_notif2.save()
    new_notif1.save()


@login_required(login_url='signin')
def notifications(request):
    """
    POST: Accept/refuse an invitation or delete a notification
    GET: Display all the invitations and notifications
    :param request: the request
    :return: a response
    """
    private_key = get_private_key(request.user.username)
    if request.method == 'POST':
        form_id = request.POST['form_id']
        if form_id == 'event':
            event_id = request.POST['event_id']
            form = EventInvitationForm(request.POST, event_id=event_id)
            event = get_object_or_404(Event, id=event_id)
            if form.is_valid():
                # Accept or refuse an event invitation
                if form.cleaned_data['accept']:
                    # Accept the event invitation
                    accept_event_invitation(event, request.user, private_key)
                elif form.cleaned_data['refuse']:
                    # Refuse the event invitation
                    refuse_event_invitation(event, request.user, private_key)
        elif form_id == 'contact':
            # Accept or refuse a contact invitation
            contact_username = request.POST['username']
            form = ContactInvitationForm(request.POST, username=contact_username)
            user = get_object_or_404(User, username=contact_username)
            contact_invitation = get_contact_invitation(request.user, user, private_key)
            if form.is_valid():
                if form.cleaned_data['accept']:
                    # Accept the contact invitation
                    accept_contact_invitation(user, request.user)
                    contact_invitation.delete()
                elif form.cleaned_data['refuse']:
                    # Refuse the contact invitation
                    contact_invitation.delete()
        elif form_id == 'notification':
            # Delete a notification
            notification_id = request.POST['notification']
            if verify_uuid(notification_id):
                notification = get_object_or_404(Notification, id=notification_id)
                notification.delete()
            else:
                raise forms.ValidationError("The ID of the notification doesn't respect the uuid format")
        return redirect(request.path)
    else:
        event_form = EventInvitationForm(event_id='')
        contact_form = ContactInvitationForm(username='')
        event_invitations = decrypt_event_invitations(request.user, private_key)
        contact_invitations = decrypt_contact_invitations(request.user, private_key)
        notification = decrypt_notifications(request.user, private_key)
        return render(request, "notifications.html", {"event_invitations": event_invitations,
                                                      "contact_invitations": contact_invitations,
                                                      "notifications": notification,
                                                      "event_form": event_form,
                                                      "contact_form": contact_form})


def password_reset_done(request):
    """
    Show that the password has been reset
    :param request the request
    """
    return render(request, 'password_reset_done.html')


def verify_uuid(uuid_input):
    """
    Verify if a string that represent a UUID is in the good form
    :param uuid_input: the string
    :return: boolean
    """
    try:
        # Try to convert the input value to a UUID object
        uuid_obj = uuid.UUID(uuid_input)
        return True
    except ValueError:
        # If the input value is not a valid UUID, return False
        return False
