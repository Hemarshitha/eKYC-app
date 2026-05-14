from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SelectField, TextAreaField, FileField
from wtforms.validators import DataRequired, Email, Length, ValidationError
import re

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=80)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])
    
class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])

class UploadForm(FlaskForm):
    document_type = SelectField('Document Type', choices=[
        ('aadhaar', 'Aadhaar Card'),
        ('pan', 'PAN Card'),
        ('photo', 'Passport Photo')
    ], validators=[DataRequired()])
    file = FileField('Document', validators=[DataRequired()])

class RejectForm(FlaskForm):
    reason = TextAreaField('Rejection Reason', validators=[DataRequired(), Length(max=500)])