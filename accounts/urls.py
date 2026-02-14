from django.urls import path
from rest_framework_simplejwt import views as jwt_views

from accounts import views


urlpatterns = [
    path('', views.home, name='home'),
    path('api/signup/', views.SignupView.as_view(), name='signup'),
    path('api/token/', views.CustomTokenObtainPairView.as_view(), name ='token_obtain_pair'),
    path('api/token/refresh/', jwt_views.TokenRefreshView.as_view(), name ='token_refresh'),

    # Password reset URLs
    path('api/forgot-password/', views.ForgotPasswordView.as_view(), name='forgot_password'),
    path('api/password-reset/<uidb64>/<token>/', views.PasswordResetConfirmView.as_view(), name='password_reset_confirm'),
    path('api/update-password/', views.UpdatePasswordView.as_view(), name='update-password'),
]
