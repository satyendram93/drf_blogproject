from rest_framework import serializers
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from django.contrib.auth import authenticate
from django.contrib.auth import get_user_model
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.urls import reverse
from django.conf import settings
import secrets
import hashlib
from datetime import timedelta
from django.utils import timezone
from .models import Profile

User = get_user_model()

class CustomUserSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=8)
    class Meta:
        model = User
        fields = ('id', 'email', 'first_name', 'last_name', 'password', 'is_active', 'date_joined')
        read_only_fields = ('id', 'is_active', 'date_joined')
    
    def create(self, validated_data):
        # Extract password
        password = validated_data.pop('password')
        
        # Create user using manager (email FIRST, then password, then kwargs)
        user = User.objects.create_user(
            validated_data.pop('email'),  # Positional: email
            password,                     # Positional: password
            **validated_data              # Keyword args: first_name, last_name
        )
        
        # Auto-create profile
        Profile.objects.get_or_create(user=user)
        return user

    def update(self, instance, validated_data):
        password = validated_data.pop('password', None)
        super().update(instance, validated_data)
        
        if password:
            instance.set_password(password)
            instance.save()
        return instance

class ProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = Profile
        fields = '__all__'
        read_only_fields = ('user',)




class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    # username_field = 'email'  # Use email instead of username
    
    def validate(self, attrs):
        email = attrs.get('email')
        password = attrs.get('password')
        
        if email and password:
            user = authenticate(email=email, password=password)
            if not user:
                raise serializers.ValidationError('Invalid email or password')
        
        attrs['username'] = email  # Convert email to username for parent
        return super().validate(attrs)
    


class ForgotPasswordSerializer(serializers.Serializer):
    email = serializers.EmailField()

    def validate_email(self, value):
        if not User.objects.filter(email=value).exists():
            raise serializers.ValidationError("No user with this email.")
        return value

class ResetPasswordSerializer(serializers.Serializer):
    uid = serializers.CharField()
    token = serializers.CharField()
    password = serializers.CharField(min_length=8)

class UpdatePasswordSerializer(serializers.Serializer):
    old_password = serializers.CharField()
    new_password = serializers.CharField(min_length=8)