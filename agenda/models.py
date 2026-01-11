from django.db import models
from django.contrib.auth import get_user_model
import uuid
from datetime import datetime, timedelta
from django_cryptography.fields import encrypt

User = get_user_model()


class Profile(models.Model):
    """
    Represent the profile of a User
    """
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    name = models.TextField()
    mac_name = models.TextField()
    contact = models.TextField()
    mac_contact = models.TextField()
    reset_password_token = models.CharField(max_length=40, blank=True, null=True)
    public_key = models.TextField()
    symmetric_key = models.TextField()
    encrypted_keys = models.TextField()

    def __str__(self):
        return self.user.username


class Event(models.Model):
    """
    Represent an event
    """
    title = models.TextField()
    mac_title = models.TextField()
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    owner_name = models.TextField()  # Encrypted with the symmetric key
    mac_owner_name = models.TextField()
    attendees = models.TextField()
    mac_attendees = models.TextField()
    begintime = models.TextField()
    mac_begintime = models.TextField()
    endtime = models.TextField()
    mac_endtime = models.TextField()
    location = models.TextField()
    mac_location = models.TextField()
    description = models.TextField()
    mac_description = models.TextField()
    symmetric_key = models.TextField()
    encrypted_keys = models.TextField()  # To store a dict that contains the symmetric keys for each attendee

    def __str__(self):
        return str(id)


class EventInvitation(models.Model):
    """
    Represent an invitation to an event
    """
    guest_id = models.TextField()
    mac_guest_id = models.TextField()
    event_id = models.TextField()
    mac_event_id = models.TextField()
    owner_name = models.TextField()
    mac_owner_name = models.TextField()
    event_title = models.TextField()
    mac_event_title = models.TextField()
    symmetric_key = models.TextField()
    symmetric_key_guest = models.TextField()


class ContactInvitation(models.Model):
    """
    Represent an invitation to a contact list
    """
    guest_id = models.TextField()
    mac_guest_id = models.TextField()
    user_id = models.TextField()
    mac_user_id = models.TextField()
    symmetric_key = models.TextField()
    symmetric_key_guest = models.TextField()


class Notification(models.Model):
    """
    Represent a notification
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    user = models.TextField()
    mac_user = models.TextField()
    message = models.TextField()
    mac_message = models.TextField()
    symmetric_key = models.TextField()
