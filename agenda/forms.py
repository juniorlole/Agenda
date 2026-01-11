import re

from django import forms
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from django.core.validators import RegexValidator, EmailValidator
from django.db.models import Q
import uuid
from zxcvbn_password.fields import PasswordField, PasswordConfirmationField

from agenda.models import Event, EventInvitation


class EventForm(forms.Form):
    """
    Represent the form of an event
    """
    description_regex = RegexValidator(
        regex=r'^[A-Za-z0-9_ ]{0,255}$',
        message="Invalid description. Description must contain only letters, digits and spaces"
    )

    title = forms.CharField(max_length=200, required=True, error_messages={'required': 'Please enter a title for the '
                                                                                       'event.'})
    begin = forms.DateTimeField(required=True, error_messages={'required': 'Please enter a begin date for the event.'},
                                input_formats=['%Y-%m-%d %H:%M:%S'])
    end = forms.DateTimeField(required=True,
                              error_messages={'required': 'Please enter an end date for the event.'},
                              input_formats=['%Y-%m-%d %H:%M:%S'])
    location = forms.CharField(max_length=100, required=True, error_messages={'required': 'Please enter a location '
                                                                                          'for the event.'})

    description = forms.CharField(validators=[description_regex],widget=forms.Textarea, max_length=256, required=False)


    def clean(self):
        """
        Verify the cleaned data
        :return: the cleaned data
        """
        cleaned_data = super().clean()
        # Validate the begin and end fields
        if 'begin' in cleaned_data and 'end' in cleaned_data:
            # Compile the regex to match the `YYYY-MM-DD HH:MM:SS` format
            regex = re.compile(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$')
            begin = cleaned_data['begin']
            begin_string = begin.strftime('%Y-%m-%d %H:%M:%S')
            if not regex.match(begin_string):
                self.add_error('begin', 'Invalid date format. Use YYYY-MM-DD HH:MM:SS')
            end = cleaned_data['begin']
            end_string = end.strftime('%Y-%m-%d %H:%M:%S')
            if not regex.match(end_string):
                self.add_error('end', 'Invalid date format. Use YYYY-MM-DD HH:MM:SS')
            if cleaned_data['end'] <= cleaned_data['begin']:
                self.add_error('end', 'End date must be after begin date.')
        else:
            self.add_error('begin', 'The format of the date doesn\'t respect the form YYYY-MM-DD HH:MM:SS'
                                    ' or the field is not filled')
        return cleaned_data

    def clean_title(self):
        """
        Verify the title
        :return: the title
        """
        cleaned_data = super().clean()
        title = cleaned_data.get("title")
        title_regex = r'^[A-Z][A-Za-z0-9_ ]{0,199}$'
        # We verify that the title has the good form and a max_length of 200
        if not re.match(title_regex, title):
            self.add_error('title', 'Invalid title. Title must start with an uppercase letter and '
                                    'contain only letters, digits, underscores, and spaces.')
        return title

    def clean_location(self):
        """
        Verify the location
        :return: the location
        """
        cleaned_data = super().clean()
        location = cleaned_data.get("location")
        location_regex = r'^[A-Za-z0-9_ ,.-]{0,99}$'
        # We verify that the location has the good form and a max_length of 100
        if not re.match(location_regex, location):
            self.add_error('location', 'Invalid location. Location must contain only letters, digits, '
                                       'spaces, \",\", \".\" and \"-\"')
        return location


class SignUpForm(forms.Form):
    """
    Represent the form of the signup
    """
    name_regex = RegexValidator(
        regex=r'^[A-Z][a-z]{2,149}$',
        message="Names must begin with an uppercase letter followed by lowercase letters."
    )
    username_regex = RegexValidator(
        regex=r'^[a-zA-Z][a-zA-Z0-9]{5,149}$',
        message="Username must begin with a letter followed by letters or digits and have a length of at least 6 "
                "characters and a maximum of 150 characters. "
    )
    username = forms.CharField(validators=[username_regex], min_length=5, max_length=150)
    email = forms.EmailField(validators=[EmailValidator],
                             error_messages={'invalid': 'Please enter a valid email address.'})
    first_name = forms.CharField(validators=[name_regex], min_length=2, max_length=150)
    last_name = forms.CharField(validators=[name_regex], min_length=2, max_length=150)
    password = PasswordField()
    confirm_password = PasswordConfirmationField(confirm_with='password')

    def clean(self):
        cleaned_data = super().clean()
        password = cleaned_data.get("password")
        confirm_password = cleaned_data.get("password2")
        if password and confirm_password and password != confirm_password:
            self.add_error("confirm_password", "Passwords do not match.")

    def clean_username(self):
        username = self.cleaned_data['username']
        if User.objects.filter(username=username).exists():
            self.add_error("username", "This username is already taken.")
        return username

    def clean_email(self):
        email = self.cleaned_data['email']
        if User.objects.filter(email=email).exists():
            self.add_error("email", "This email is already taken.")
        return email


class SignInForm(forms.Form):
    """
    Represent the form of the signin
    """
    username = forms.CharField(max_length=150)
    password = forms.CharField(widget=forms.PasswordInput)

    def clean(self):
        cleaned_data = super().clean()
        username = cleaned_data.get("username")
        password = cleaned_data.get("password")
        user = authenticate(username=username, password=password)
        if user is None:
            self.add_error("username", "The username or the password is wrong.")
        return cleaned_data


class EmailForm(forms.Form):
    """
    Represent the form ot the email
    """
    email = forms.EmailField()


class ResetPasswordForm(forms.Form):
    """
    Represent the form of the reset password
    """
    password = forms.CharField(widget=forms.PasswordInput)
    token = forms.CharField()


class EventContactForm(forms.Form):
    """
    Represent the form of the event contact
    """
    # We add the contact_list in the args of the ContactForm to display it
    def __init__(self, *args, **kwargs):
        contact_list = kwargs.pop('contact_list')
        self.event_id = kwargs.pop('event_id')
        super().__init__(*args, **kwargs)
        self.fields['contact_list'] = forms.MultipleChoiceField(
            widget=forms.CheckboxSelectMultiple,
            choices=[(contact, contact) for contact in contact_list],
            required=True
        )

    def clean(self):
        cleaned_data = super().clean()
        usernames = cleaned_data.get("contact_list")
        event_id = self.event_id
        # We verify that the event exists
        if Event.objects.filter(id=event_id).exists():
            for user in usernames:
                # If an invitation has already been sent to the user
                if EventInvitation.objects.filter(Q(event_id=event_id) &
                                                  Q(guest_id=User.objects.get(username=user))).exists():
                    self.add_error("contact_list", "You are trying to add a user that already has been invited")
        else:
            self.add_error(error="The event doesn't exist")
        return cleaned_data


class AddContactForm(forms.Form):
    """
    Represent the form to add contact
    """
    def __init__(self, *args, **kwargs):
        contact_list = kwargs.pop('contact_list')
        self.user = kwargs.pop('user')
        super().__init__(*args, **kwargs)
        self.fields['contact_list'] = forms.MultipleChoiceField(
            widget=forms.CheckboxSelectMultiple(attrs={'id': 'id_contact_list'}),
            choices=[(contact, contact) for contact in contact_list],
            required=True
        )

    def clean(self):
        cleaned_data = super().clean()
        usernames = cleaned_data.get("contact_list")  # list of the users to add
        if usernames is None:
            self.add_error("contact_list", "There is no users to add")
        return cleaned_data


class SearchForm(forms.Form):
    """
    Represent the form to search
    """
    search_regex = RegexValidator(
        regex=r'^[a-zA-Z0-9]*$',
        message="The research field must only contain letters and / or digits"
    )
    search = forms.CharField(label='Search', max_length=100, validators=[search_regex], required=False)


class EventInvitationForm(forms.Form):
    """
    Represent the form of the event invitation
    """
    def __init__(self, *args, **kwargs):
        self.event_id = kwargs.pop('event_id')
        super().__init__(*args, **kwargs)

    accept = forms.BooleanField(required=False, label="Accept")
    refuse = forms.BooleanField(required=False, label="Refuse")

    def clean(self):
        cleaned_data = super().clean()
        accept = cleaned_data.get("accept")
        refuse = cleaned_data.get("refuse")
        if not verify_uuid(self.event_id):
            raise forms.ValidationError("The ID of the event doesn't respect the uuid format")
        if accept and refuse:
            self.add_error("accept", "You cannot select both Accept and Refuse.")
            self.add_error("refuse", "You cannot select both Accept and Refuse.")
        return cleaned_data


class ContactInvitationForm(forms.Form):
    """
        Represent the form of the event invitation
    """
    def __init__(self, *args, **kwargs):
        self.username = kwargs.pop('username')
        super().__init__(*args, **kwargs)

    accept = forms.BooleanField(required=False, label="Accept")
    refuse = forms.BooleanField(required=False, label="Refuse")

    def clean(self):
        cleaned_data = super().clean()
        accept = cleaned_data.get("accept")
        refuse = cleaned_data.get("refuse")
        if not verify_username(self.username):
            raise forms.ValidationError("The username doesn't respect the username format")
        if accept and refuse:
            self.add_error("accept", "You cannot select both Accept and Refuse.")
            self.add_error("refuse", "You cannot select both Accept and Refuse.")
        return cleaned_data


def verify_uuid(uuid_input):
    try:
        # Try to convert the input value to a UUID object
        uuid_obj = uuid.UUID(uuid_input)
        return True
    except ValueError:
        # If the input value is not a valid UUID, return False
        return False


def verify_username(username):
    """
    Verify the username
    :param username: the username
    :return:
    """
    username_regex = r'^[a-zA-Z][a-zA-Z0-9]{5,149}$'
    if re.match(username_regex, username):
        return True
    return False
