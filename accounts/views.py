from rest_framework import status, generics, permissions
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import AllowAny
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView
from django.contrib.auth import get_user_model
from django.shortcuts import redirect,render
from django.http import HttpResponse
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.conf import settings
from django.urls import reverse
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from django.utils.encoding import force_str, force_bytes
from django.contrib.auth.tokens import default_token_generator
from django.conf import settings
import secrets
from datetime import timedelta
from django.utils import timezone
from .models import Profile
from .serializers import  CustomUserSerializer, CustomTokenObtainPairSerializer, ForgotPasswordSerializer, ResetPasswordSerializer, UpdatePasswordSerializer

User = get_user_model()



def home(request):
    return HttpResponse('Welcome!')



class CustomTokenObtainPairView(TokenObtainPairView):
    serializer_class = CustomTokenObtainPairSerializer


class SignupView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = CustomUserSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            Profile.objects.get_or_create(user=user)

            # Send welcome email - pass request
            self.send_welcome_email(user, request)
            
            refresh = RefreshToken.for_user(user)  # ONE LINE ✅
            
            return Response({
                'user': CustomUserSerializer(user).data,
                'refresh': str(refresh),
                'access': str(refresh.access_token),
            }, status=status.HTTP_201_CREATED)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    def send_welcome_email(self, user, request):
        # Use request domain first, fallback to SITE_URL
        domain = request.get_host()
        print('domain: ', domain)
        protocol = 'https' if request.is_secure() else 'http'
        print('protocol: ', protocol)
        login_url = f"{protocol}://{domain}{reverse('token_obtain_pair')}"
        print('login_url: ', login_url)
        login_link = f"{login_url}?email={user.email}"
        print('login_link: ', login_link)
        subject = 'Welcome to Our Platform!'
        message = render_to_string('accounts/welcome_email.html', {
            'user': user,
            'login_link': login_link,
        })
        
        send_mail(
            subject=subject,
            message=message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
            html_message=message,  # Use HTML version
            fail_silently=False,
        )


class ForgotPasswordView(APIView):
    permission_classes = [AllowAny]
    
    def post(self, request):
        serializer = ForgotPasswordSerializer(data=request.data)
        if serializer.is_valid():
            email = serializer.validated_data['email']
            user = User.objects.get(email=email)
            
            # Generate reset token
            token = default_token_generator.make_token(user)
            uid = urlsafe_base64_encode(force_bytes(user.pk))
            # Send reset email
            reset_url = request.build_absolute_uri(
                reverse('password_reset_confirm', args=[uid, token])
            )
            
            self.send_reset_email(user, reset_url)
            
            return Response({
                'message': 'Password reset email sent successfully.'
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    def send_reset_email(self, user, reset_url):
        subject = 'Reset Your Password'
        message = render_to_string('accounts/password_reset_email.html', {
            'user': user,
            'reset_url': reset_url,
        })
        
        send_mail(
            subject=subject,
            message=message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
            html_message=message,
            fail_silently=False,
        )

class PasswordResetConfirmView(APIView):
    permission_classes = [permissions.AllowAny]
    
    def get(self, request, uidb64, token):
        """Frontend loads this page - return token validity for UI"""
        try:
            uid = force_str(urlsafe_base64_decode(uidb64))
            user = User.objects.get(pk=uid)
            
            if default_token_generator.check_token(user, token):
                return Response({
                    'message': 'Token is valid. You can reset your password.',
                    'uid': uidb64,
                    'token': token
                }, status=status.HTTP_200_OK)
            else:
                return Response({
                    'error': 'Invalid or expired token.'
                }, status=status.HTTP_400_BAD_REQUEST)
        except (TypeError, ValueError, OverflowError, User.DoesNotExist):
            return Response({
                'error': 'Invalid reset link.'
            }, status=status.HTTP_400_BAD_REQUEST)
    
    def post(self, request, uidb64, token):
        """User submits new password form"""
        serializer = ResetPasswordSerializer(data=request.data)
        if serializer.is_valid():
            try:
                uid = force_str(urlsafe_base64_decode(uidb64))
                user = User.objects.get(pk=uid)
                
                if default_token_generator.check_token(user, token):
                    user.set_password(serializer.validated_data['password'])
                    user.save()
                    return Response({
                        'message': 'Password reset successfully. Please login.'
                    }, status=status.HTTP_200_OK)
                else:
                    return Response({
                        'error': 'Invalid or expired token.'
                    }, status=status.HTTP_400_BAD_REQUEST)
            except (TypeError, ValueError, OverflowError, User.DoesNotExist):
                return Response({
                    'error': 'Invalid reset link.'
                }, status=status.HTTP_400_BAD_REQUEST)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class UpdatePasswordView(APIView):
    # Requires authentication
    # permission_classes = [IsAuthenticated]  # Uncomment for protected endpoint
    
    def post(self, request):
        serializer = UpdatePasswordSerializer(data=request.data)
        if serializer.is_valid():
            user = request.user  # Assumes JWT authentication
            
            if user.check_password(serializer.validated_data['old_password']):
                user.set_password(serializer.validated_data['new_password'])
                user.save()
                
                try:
                    refresh = RefreshToken.for_user(user)
                except:
                    pass  # Token already expired
                
                return Response({
                    'message': 'Password updated successfully.'
                }, status=status.HTTP_200_OK)
            else:
                return Response({
                    'error': 'Old password is incorrect.'
                }, status=status.HTTP_400_BAD_REQUEST)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)