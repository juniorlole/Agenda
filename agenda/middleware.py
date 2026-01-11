from django.http import HttpResponse

MAX_AUTHENTICATE_ATTEMPTS = 5


class ThrottleMiddleware:
    """
    Will limit the number of attempts to sign in
    """
    def __init__(self, get_response):
        self.get_response = get_response
        self.authenticate_attempts = {}

    def __call__(self, request):
        if request.path == '/signin/' or request.path == '/signup/signin/':
            if request.META['REMOTE_ADDR'] in self.authenticate_attempts:
                self.authenticate_attempts[request.META['REMOTE_ADDR']] += 1
            else:
                self.authenticate_attempts[request.META['REMOTE_ADDR']] = 1

            if self.authenticate_attempts[request.META['REMOTE_ADDR']] > MAX_AUTHENTICATE_ATTEMPTS:
                return HttpResponse("Too many signin attempts. Please try again later.")

        response = self.get_response(request)
        return response
