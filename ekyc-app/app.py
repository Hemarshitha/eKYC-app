import os
import uuid
import filetype
from pathlib import Path
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, make_response, abort, g, Blueprint
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, SelectField, TextAreaField, FileField
from wtforms.validators import DataRequired, Email, Length
from werkzeug.utils import secure_filename
import jwt
from dotenv import load_dotenv
from flask_mail import Mail, Message
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', 'dev-secret')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///ekyc.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024
app.config['UPLOAD_FOLDER'] = Path('storage/encrypted')
app.config['UPLOAD_FOLDER'].mkdir(parents=True, exist_ok=True)

csrf = CSRFProtect(app)
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
# ---------- Mail Configuration ----------
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'yourgmail@gmail.com'
app.config['MAIL_PASSWORD'] = 'your_app_password'

mail = Mail(app)
# ---------- Models (unchanged) ----------
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(20), default='customer')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    failed_attempts = db.Column(db.Integer, default=0)
    lock_until = db.Column(db.DateTime, nullable=True)
    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)

class Document(db.Model):
    __tablename__ = 'documents'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    document_type = db.Column(db.String(20), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False)
    mime_type = db.Column(db.String(100), nullable=False)
    status = db.Column(db.String(20), default='pending')
    rejection_reason = db.Column(db.Text, nullable=True)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    reviewed_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    user = db.relationship('User', foreign_keys=[user_id], backref='documents')
    reviewer = db.relationship('User', foreign_keys=[reviewed_by])

class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    document_id = db.Column(db.Integer, db.ForeignKey('documents.id'), nullable=True)
    ip_address = db.Column(db.String(45), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    details = db.Column(db.Text, nullable=True)
    user = db.relationship('User', foreign_keys=[user_id])

# ---------- AES-256 helpers ----------
AES_KEY = base64.b64decode(os.environ.get('AES_ENCRYPTION_KEY', ''))
def encrypt_file_data(data: bytes) -> bytes:
    aesgcm = AESGCM(AES_KEY)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, data, None)
    return nonce + ct
def decrypt_file_data(encrypted_data: bytes) -> bytes:
    aesgcm = AESGCM(AES_KEY)
    nonce = encrypted_data[:12]
    ct = encrypted_data[12:]
    return aesgcm.decrypt(nonce, ct, None)

# ---------- JWT helpers ----------
JWT_SECRET = os.environ.get('JWT_SECRET_KEY', 'jwt-secret')
def generate_jwt(user_id):
    payload = {'user_id': user_id, 'exp': datetime.utcnow() + timedelta(hours=24)}
    return jwt.encode(payload, JWT_SECRET, algorithm='HS256')
def decode_jwt(token):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=['HS256'])['user_id']
    except:
        return None
def get_current_user():
    token = request.cookies.get('access_token')
    if not token:
        return None
    user_id = decode_jwt(token)
    if user_id:
        return User.query.get(user_id)
    return None
def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user = get_current_user()
            if not user:
                flash('Please login', 'danger')
                return redirect(url_for('auth.login'))
            if user.role not in roles:
                abort(403)
            g.current_user = user
            return f(*args, **kwargs)
        return decorated
    return decorator

def log_audit(user_id, action, ip, doc_id=None, details=None):
    log = AuditLog(user_id=user_id, action=action, ip_address=ip, document_id=doc_id, details=details)
    db.session.add(log)
    db.session.commit()
def get_client_ip():
    return request.headers.get('X-Forwarded-For', request.remote_addr) or '127.0.0.1'

# ---------- Forms ----------
class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=80)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired()])

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])

class UploadForm(FlaskForm):
    document_type = SelectField('Document Type', choices=[('Aadhaar','Aadhaar'),('PAN','PAN'),('Photo','Photo')], validators=[DataRequired()])
    document_file = FileField('Document', validators=[DataRequired()])

# ---------- Context processor ----------
@app.context_processor
def inject_now():
    return {'now': datetime.utcnow()}

# ---------- Blueprint: main ----------
main_bp = Blueprint('main', __name__)
@main_bp.route('/')
def index():
    user = get_current_user()
    if not user:
        return redirect(url_for('auth.login'))
    g.current_user = user
    if user.role == 'customer':
        return redirect(url_for('customer.dashboard'))
    elif user.role == 'verifier':
        return redirect(url_for('verifier.dashboard'))
    else:
        return redirect(url_for('admin.dashboard'))
app.register_blueprint(main_bp)

# ---------- Blueprint: auth ----------
auth_bp = Blueprint('auth', __name__)
@auth_bp.route('/login', methods=['GET','POST'])
def login():

    form = LoginForm()

    if form.validate_on_submit():

        user = User.query.filter_by(username=form.username.data).first()

        if user:

            if user.lock_until and datetime.utcnow() < user.lock_until:

                remaining = int((user.lock_until - datetime.utcnow()).total_seconds())

                flash(
                    f'Account locked due to multiple failed attempts. Try again in {remaining} seconds.',
                    'danger'
                )

                return render_template('login.html', form=form)

            if user.check_password(form.password.data):

                user.failed_attempts = 0
                user.lock_until = None

                db.session.commit()

                flash(
                    f'Login alert: Welcome {user.username}. If this was not you, change your password immediately.',
                    'warning'
                )

                token = generate_jwt(user.id)

                resp = make_response(redirect(url_for('main.index')))

                resp.set_cookie(
                    'access_token',
                    token,
                    httponly=True,
                    samesite='Lax',
                    secure=True
                )

                log_audit(user.id, 'login', get_client_ip())

                return resp

            else:

                user.failed_attempts += 1

                if user.failed_attempts >= 3:

                    user.lock_until = datetime.utcnow() + timedelta(minutes=1)

                    user.failed_attempts = 0

                    flash(
                        'Too many failed login attempts. Account locked for 1 minute.',
                        'danger'
                    )

                else:

                    remaining_attempts = 3 - user.failed_attempts

                    flash(
                        f'Invalid credentials. {remaining_attempts} attempts remaining.',
                        'danger'
                    )

                db.session.commit()

        else:
            flash('Invalid credentials', 'danger')

    return render_template('login.html', form=form)

@auth_bp.route('/register', methods=['GET','POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        if form.password.data != form.confirm_password.data:
            flash('Passwords do not match', 'danger')
            return render_template('register.html', form=form)
        if User.query.filter_by(username=form.username.data).first():
            flash('Username taken', 'danger')
            return render_template('register.html', form=form)
        if User.query.filter_by(email=form.email.data).first():
            flash('Email already registered', 'danger')
            return render_template('register.html', form=form)
        user = User(username=form.username.data, email=form.email.data, role='customer')
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Account created! Please login.', 'success')
        return redirect(url_for('auth.login'))
    return render_template('register.html', form=form)

@auth_bp.route('/logout')
def logout():
    resp = make_response(redirect(url_for('auth.login')))
    resp.set_cookie('access_token', '', expires=0)
    flash('Logged out', 'info')
    return resp
app.register_blueprint(auth_bp)

# ---------- Blueprint: customer ----------
customer_bp = Blueprint('customer', __name__)
@customer_bp.route('/dashboard')
@role_required('customer')
def dashboard():
    docs = Document.query.filter_by(user_id=g.current_user.id).order_by(Document.uploaded_at.desc()).all()
    for d in docs:
        d.upload_date = d.uploaded_at
        d.reviewer = d.reviewer
    return render_template('customer_dashboard.html', documents=docs)

@customer_bp.route('/upload', methods=['GET','POST'])
@role_required('customer')
def upload():
    form = UploadForm()

    if form.validate_on_submit():
        file = form.document_file.data
        doc_type = form.document_type.data

        file_data = file.read()

        if len(file_data) > 2 * 1024 * 1024:
            flash('File exceeds 2MB', 'danger')
            return redirect(url_for('customer.upload'))

        kind = filetype.guess(file_data[:261])
        allowed = ['application/pdf', 'image/jpeg', 'image/png']

        if kind is None or kind.mime not in allowed:
            flash('Invalid file type. Only PDF, JPG, JPEG, PNG.', 'danger')
            return redirect(url_for('customer.upload'))

        existing = Document.query.filter_by(
            user_id=g.current_user.id,
            document_type=doc_type
        ).first()

        if existing and existing.status in ['pending','approved']:
            flash(f'You already have a {doc_type} document that is {existing.status}.', 'warning')
            return redirect(url_for('customer.dashboard'))

        encrypted = encrypt_file_data(file_data)

        fname = f"{uuid.uuid4().hex}.enc"

        (app.config['UPLOAD_FOLDER'] / fname).write_bytes(encrypted)

        doc = Document(
            user_id=g.current_user.id,
            document_type=doc_type,
            original_filename=secure_filename(file.filename),
            stored_filename=fname,
            mime_type=kind.mime,
            status='pending'
        )

        db.session.add(doc)
        db.session.commit()

        log_audit(
            g.current_user.id,
            'upload',
            get_client_ip(),
            doc.id,
            f'Uploaded {doc_type}'
        )

        flash('Document uploaded and encrypted successfully', 'success')

        return redirect(url_for('customer.dashboard'))

    return render_template('customer_upload.html', form=form)


@customer_bp.route('/change-password', methods=['GET', 'POST'])
@role_required('customer', 'verifier', 'admin')
def change_password():

    if request.method == 'POST':

        current = request.form.get('current_password')
        new = request.form.get('new_password')
        confirm = request.form.get('confirm_password')

        if not g.current_user.check_password(current):
            flash('Current password is incorrect', 'danger')

        elif len(new) < 6:
            flash('New password must be at least 6 characters', 'danger')

        elif new != confirm:
            flash('Passwords do not match', 'danger')

        else:
            g.current_user.set_password(new)
            db.session.commit()

            log_audit(
                g.current_user.id,
                'change_password',
                get_client_ip()
            )

            flash('Password changed successfully', 'success')

            return redirect(url_for('main.index'))

    return render_template('change_password.html')
app.register_blueprint(customer_bp, url_prefix='/customer')

# ---------- Blueprint: verifier ----------
verifier_bp = Blueprint('verifier', __name__)
@verifier_bp.route('/dashboard')
@role_required('verifier','admin')
def dashboard():
    pending = Document.query.filter_by(status='pending').order_by(Document.uploaded_at).all()
    approved = Document.query.filter_by(status='approved').order_by(Document.reviewed_at.desc()).limit(50).all()
    rejected = Document.query.filter_by(status='rejected').order_by(Document.reviewed_at.desc()).limit(50).all()
    for doc_list in (pending, approved, rejected):
        for d in doc_list:
            d.customer = d.user
            d.upload_date = d.uploaded_at
    return render_template('verifier_dashboard.html', pending=pending, approved=approved, rejected=rejected)

@verifier_bp.route('/document/<int:id>/view')
@role_required('verifier','admin')
def view_document(id):
    doc = Document.query.get_or_404(id)
    enc_path = app.config['UPLOAD_FOLDER'] / doc.stored_filename
    if not enc_path.exists():
        abort(404)
    encrypted = enc_path.read_bytes()
    decrypted = decrypt_file_data(encrypted)
    log_audit(g.current_user.id, 'view_document', get_client_ip(), doc.id)
    response = make_response(decrypted)
    response.headers['Content-Type'] = doc.mime_type
    response.headers['Content-Disposition'] = f'inline; filename="{doc.original_filename}"'
    return response

@verifier_bp.route('/document/<int:id>/approve', methods=['POST'])
@role_required('verifier','admin')
def approve_document(id):
    doc = Document.query.get_or_404(id)
    if doc.status != 'pending':
        flash('Already processed', 'warning')
        return redirect(url_for('verifier.dashboard'))
    doc.status = 'approved'
    doc.reviewed_at = datetime.utcnow()
    doc.reviewed_by = g.current_user.id
    db.session.commit()
    log_audit(g.current_user.id, 'approve_document', get_client_ip(), doc.id)
    flash(f'Document #{id} approved', 'success')
    return redirect(url_for('verifier.dashboard'))

@verifier_bp.route('/document/<int:id>/reject', methods=['POST'])
@role_required('verifier','admin')
def reject_document(id):
    doc = Document.query.get_or_404(id)
    reason = request.form.get('rejection_reason')
    if not reason:
        flash('Rejection reason required', 'danger')
        return redirect(url_for('verifier.dashboard'))
    doc.status = 'rejected'
    doc.rejection_reason = reason
    doc.reviewed_at = datetime.utcnow()
    doc.reviewed_by = g.current_user.id
    db.session.commit()
    log_audit(g.current_user.id, 'reject_document', get_client_ip(), doc.id, reason)
    flash(f'Document #{id} rejected', 'success')
    return redirect(url_for('verifier.dashboard'))
app.register_blueprint(verifier_bp, url_prefix='/verifier')

# ---------- Blueprint: admin ----------
admin_bp = Blueprint('admin', __name__)
@admin_bp.route('/dashboard')
@role_required('admin')
def dashboard():
    stats = {
        'total_users': User.query.count(),
        'total_documents': Document.query.count(),
        'pending_count': Document.query.filter_by(status='pending').count(),
        'approved_count': Document.query.filter_by(status='approved').count(),
        'rejected_count': Document.query.filter_by(status='rejected').count(),
        'customer_count': User.query.filter_by(role='customer').count(),
        'verifier_count': User.query.filter_by(role='verifier').count(),
    }
    activities = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(20).all()
    return render_template('admin_dashboard.html', stats=stats, activities=activities)

@admin_bp.route('/users')
@role_required('admin')
def users():
    users = User.query.all()
    return render_template('admin_users.html', users=users)

@admin_bp.route('/users/<int:user_id>/role', methods=['POST'])
@role_required('admin')
def change_role(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == g.current_user.id:
        flash('Cannot change your own role', 'danger')
        return redirect(url_for('admin.users'))
    new_role = request.form.get('role')
    if new_role not in ['customer','verifier','admin']:
        flash('Invalid role','danger')
        return redirect(url_for('admin.users'))
    user.role = new_role
    db.session.commit()
    log_audit(g.current_user.id, 'change_role', get_client_ip(), None, f'Changed {user.username} to {new_role}')
    flash(f'Role updated for {user.username}','success')
    return redirect(url_for('admin.users'))

@admin_bp.route('/audit')
@role_required('admin')
def audit():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).all()
    return render_template('admin_audit.html', logs=logs)
app.register_blueprint(admin_bp, url_prefix='/admin')

# ---------- Create tables and default admin ----------
with app.app_context():
    db.create_all()
    if not User.query.filter_by(role='admin').first():
        admin = User(username='admin', email='admin@ekyc.local', role='admin')
        admin.set_password('Admin@123')
        db.session.add(admin)
        db.session.commit()
        print('Default admin created: admin / Admin@123')

# ---------- Run with HTTPS ----------
if __name__ == '__main__':
    app.run(debug=False, ssl_context='adhoc')
