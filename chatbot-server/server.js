/**
 * Jump PropTech Chatbot Microservice
 * Handles intelligent tenant onboarding chat with staff commands and prospect queries
 */

require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const { MongoClient, ObjectId } = require('mongodb');
const cors = require('cors');
const helmet = require('helmet');

const app = express();
const PORT = process.env.PORT || 3001;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/jumpproptech';
const JWT_SECRET = process.env.JWT_SECRET || 'your-super-secret-jwt-key-change-this-in-production';
const JWT_ISSUER = process.env.JWT_ISSUER || 'jumpproptech';

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '10mb' }));

// MongoDB connection
let db;
async function connectDB() {
  try {
    const client = new MongoClient(MONGO_URI);
    await client.connect();
    db = client.db();
    console.log('Connected to MongoDB');
  } catch (err) {
    console.error('MongoDB connection error:', err);
    process.exit(1);
  }
}

// Auth middleware - verifies JWT using same secret as PHP
function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }
  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET, { issuer: JWT_ISSUER });
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// Intent recognition
function detectIntent(message) {
  const msg = strtolower(trim(message));

  // Staff commands (start with /)
  if (msg.startsWith('/')) {
    const parts = msg.split(/\s+/);
    const command = parts[0].toLowerCase();
    const args = parts.slice(1).join(' ');
    return { intent: 'staff_command', command, args, raw: msg };
  }

  // Prospect intents
  const intents = {
    available_units: ['available units', 'vacant units', 'units available', 'any units', 'free rooms', 'empty rooms', 'show units', 'list units'],
    book_viewing: ['book viewing', 'schedule viewing', 'view unit', 'see unit', 'appointment', 'book appointment'],
    application_status: ['application status', 'my application', 'check application', 'application status', 'status of my application'],
    next_steps: ['next steps', 'what happens next', 'process', 'how to apply', 'apply process'],
    hello: ['hello', 'hi', 'hey', 'good morning', 'good afternoon', 'good evening'],
    help: ['help', 'menu', 'options', 'what can you do', 'commands']
  };

  for (const [intent, patterns] of Object.entries(intents)) {
    for (const pattern of patterns) {
      if (msg.includes(pattern)) {
        return { intent, command: null, args: msg, raw: msg };
      }
    }
  }

  return { intent: 'unknown', command: null, args: msg, raw: msg };
}

function strtolower(s) { return s.toLowerCase(); }
function trim(s) { return s.trim(); }

// Format money
function formatMoney(value) {
  return new Intl.NumberFormat('en-ZA', {
    style: 'currency',
    currency: 'ZAR',
    maximumFractionDigits: 2
  }).format(value);
}

// Process intent
async function processIntent(intent, user) {
  switch (intent.intent) {
    // STAFF COMMANDS
    case 'staff_command':
      if (!req.user) return { intent: 'error', success: false, message: 'Authentication required for staff commands.' };
      return await handleStaffCommand(intent.command, intent.args, req.user);

    // PROSPECT INQUIRIES (no auth required)
    case 'available_units':
      return await handleAvailableUnits();
    case 'book_viewing':
      return {
        intent: 'book_viewing',
        success: true,
        message: '📅 To book a viewing, please visit our website or provide:\n1. Unit number you want to view\n2. Your preferred date and time\n3. Your full name\n4. Your email and phone\n\nOr visit our leasing office in person.',
        data: {}
      };
    case 'application_status':
      if (!user) {
        return {
          intent: 'application_status',
          success: false,
          message: '📋 Please provide your email address to check your application status.',
          data: {}
        };
      }
      return await handleApplicationStatus(user);
    case 'next_steps':
      return {
        intent: 'next_steps',
        success: true,
        message: '📝 Application Process:\n1. Scan our QR code or visit our office\n2. Select an available unit\n3. Book a viewing appointment\n4. View the unit in person\n5. Complete the digital application\n6. Wait for landlord approval\n7. Receive activation invitation\n8. Sign the lease contract\n9. Pay deposit and first month\'s rent\n10. Move in!',
        data: {}
      };
    case 'hello':
      return {
        intent: 'hello',
        success: true,
        message: '👋 Hello! Welcome to Jump PropTech. I\'m your virtual leasing assistant. I can help you:\n\n• Check available units\n• Book a viewing appointment\n• Check your application status\n• Get approved for a unit\n\nHow can I help you today?',
        data: {}
      };
    case 'help':
      return {
        intent: 'help',
        success: true,
        message: '🤖 Jump PropTech Chatbot Help\n\n🔍 Available Units: \'Show available units\'\n📅 Book Viewing: \'Book a viewing for ROOM 1B\'\n📋 Application Status: \'Check my application status\'\n📝 Next Steps: \'What happens next?\'\n\n👨‍💼 Staff Commands:\n/approve APP-0001 2027-01-01 2027-12-31 4500 4500\n/reject APP-0001 reason\n/correct APP-0001 reason\n/pending\n/unit ROOM 1B\n/viewing unit_id slot_id',
        data: {}
      };
    default:
      return {
        intent: 'unknown',
        success: false,
        message: '🤔 I didn\'t understand that. Try:\n• \'Show available units\'\n• \'Book a viewing\'\n• \'Check my application status\'\n• \'What happens next?\'\n• \'Help\'',
        data: {}
      };
  }
}

// Staff command handlers
async function handleStaffCommand(command, args, user) {
  switch (command) {
    case '/approve':
      return await handleApprove(args, user);
    case '/reject':
      return await handleReject(args, user);
    case '/correct':
      return await handleCorrect(args, user);
    case '/pending':
      return await handlePending();
    case '/unit':
      return await handleUnit(args);
    case '/viewing':
      return await handleViewing(args, user);
    default:
      return {
        intent: 'unknown_command',
        success: false,
        message: `❓ Unknown command: ${command}\n\nAvailable commands:\n/approve APP-0001 lease_start lease_end deposit monthly_rent\n/reject APP-0001 reason\n/correct APP-0001 reason\n/pending\n/unit ROOM 1B\n/viewing unit_id slot_id\n/help`
      };
  }
}

// Approve application
async function handleApprove(args, user) {
  const argsArr = args.split(/\s+/);
  const appRef = (argsArr[0] || '').toUpperCase();
  const leaseStart = argsArr[1] || '';
  const leaseEnd = argsArr[2] || '';
  const deposit = argsArr[3] || '';
  const monthlyRent = argsArr[4] || '';

  if (!appRef) {
    return { intent: 'approve', success: false, message: 'Usage: /approve APP-0001 lease_start lease_end deposit monthly_rent' };
  }

  try {
    // Find application
    const app = await db.collection('tenant_applications').findOne({
      $or: [
        { contract_reference: appRef },
        { _id: new ObjectId(appRef) }
      ]
    });

    if (!app) {
      return { intent: 'approve', success: false, message: `Application ${appRef} not found.` };
    }

    if (app.status !== 'submitted' && app.status !== 'reviewing') {
      return { intent: 'approve', success: false, message: `Application ${appRef} is already ${app.status}.` };
    }

    // Update application to approved
    await db.collection('tenant_applications').updateOne(
      { _id: app._id },
      {
        $set: {
          status: 'approved',
          reviewed_by: new ObjectId(user.user_id),
          reviewed_at: new Date(),
          lease_start: leaseStart,
          lease_end: leaseEnd,
          deposit: parseFloat(deposit) || 0,
          monthly_rent: parseFloat(monthlyRent) || 0
        }
      }
    );

    // Status history
    await db.collection('application_status_history').insertOne({
      application_id: app._id,
      from_status: app.status,
      to_status: 'approved',
      changed_by: new ObjectId(user.user_id),
      reason: 'Approved via chatbot',
      created_at: new Date()
    });

    // Create invitation
    const rawToken = require('crypto').randomBytes(32).toString('hex');
    const crypto = require('crypto');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const expiresAt = new Date(Date.now() + 14 * 24 * 60 * 60 * 1000);

    await db.collection('tenant_invitations').insertOne({
      application_id: app._id,
      unit_id: app.unit_id,
      email: app.email,
      token: tokenHash,
      status: 'pending',
      expires_at: expiresAt,
      created_by: new ObjectId(user.user_id),
      created_at: new Date()
    });

    // Notification
    await db.collection('notifications').insertOne({
      user_id: null,
      email: app.email,
      phone: null,
      type: 'application_approved',
      subject: 'Application Approved',
      message: `Your application for Unit ${app.unit_number} at ${app.property_name || 'Property'} has been approved. Check your email for the activation link.`,
      channel: 'email',
      status: 'sent',
      created_at: new Date()
    });

    // Audit log
    await db.collection('audit_logs').insertOne({
      actor_user_id: new ObjectId(user.user_id),
      action: 'chatbot.approve',
      entity_type: 'tenant_application',
      entity_id: app._id,
      outcome: 'success',
      ip: 'chatbot',
      user_agent: 'chatbot',
      meta: { channel: 'chatbot', application_id: app._id },
      created_at: new Date()
    });

    return {
      intent: 'approve',
      success: true,
      message: `✅ Application ${appRef} approved. Invitation sent to ${app.email}.`,
      data: {
        application_id: app._id,
        unit_number: app.unit_number,
        tenant_email: app.email,
        invitation_token: rawToken
      }
    };
  } catch (err) {
    console.error('Approve error:', err);
    return { intent: 'approve', success: false, message: 'Application approval failed.' };
  }
}

// Reject application
async function handleReject(args, user) {
  const argsArr = args.split(/\s+/, 2);
  const appRef = (argsArr[0] || '').toUpperCase();
  const reason = (argsArr[1] || '').trim();

  if (!appRef || !reason) {
    return { intent: 'reject', success: false, message: 'Usage: /reject APP-0001 reason' };
  }

  try {
    const app = await db.collection('tenant_applications').findOne({
      $or: [
        { contract_reference: appRef },
        { _id: new ObjectId(appRef) }
      ]
    });

    if (!app) {
      return { intent: 'reject', success: false, message: `Application ${appRef} not found.` };
    }

    await db.collection('tenant_applications').updateOne(
      { _id: app._id },
      {
        $set: {
          status: 'rejected',
          rejection_reason: reason,
          reviewed_by: new ObjectId(user.user_id),
          reviewed_at: new Date()
        }
      }
    );

    await db.collection('application_status_history').insertOne({
      application_id: app._id,
      from_status: app.status,
      to_status: 'rejected',
      changed_by: new ObjectId(user.user_id),
      reason: reason,
      created_at: new Date()
    });

    await db.collection('notifications').insertOne({
      user_id: null,
      email: app.email,
      phone: null,
      type: 'application_rejected',
      subject: 'Application Rejected',
      message: `Your application for Unit ${app.unit_number} at ${app.property_name || 'Property'} was rejected. Reason: ${reason}`,
      channel: 'email',
      status: 'sent',
      created_at: new Date()
    });

    await db.collection('audit_logs').insertOne({
      actor_user_id: new ObjectId(user.user_id),
      action: 'chatbot.reject',
      entity_type: 'tenant_application',
      entity_id: app._id,
      outcome: 'success',
      ip: 'chatbot',
      user_agent: 'chatbot',
      meta: { channel: 'chatbot', reason },
      created_at: new Date()
    });

    return {
      intent: 'reject',
      success: true,
      message: `❌ Application ${appRef} rejected. Reason: ${reason}`,
      data: { application_id: app._id, tenant_email: app.email }
    };
  } catch (err) {
    console.error('Reject error:', err);
    return { intent: 'reject', success: false, message: 'Application rejection failed.' };
  }
}

// Request corrections
async function handleCorrect(args, user) {
  const argsArr = args.split(/\s+/, 2);
  const appRef = (argsArr[0] || '').toUpperCase();
  const reason = (argsArr[1] || '').trim();

  if (!appRef || !reason) {
    return { intent: 'correct', success: false, message: 'Usage: /correct APP-0001 reason' };
  }

  try {
    const app = await db.collection('tenant_applications').findOne({
      $or: [
        { contract_reference: appRef },
        { _id: new ObjectId(appRef) }
      ]
    });

    if (!app) {
      return { intent: 'correct', success: false, message: `Application ${appRef} not found.` };
    }

    await db.collection('tenant_applications').updateOne(
      { _id: app._id },
      {
        $set: {
          status: 'corrections_requested',
          corrections_reason: reason,
          corrections_requested_by: new ObjectId(user.user_id),
          corrections_requested_at: new Date(),
          reviewed_by: new ObjectId(user.user_id),
          reviewed_at: new Date()
        }
      }
    );

    await db.collection('application_status_history').insertOne({
      application_id: app._id,
      from_status: app.status,
      to_status: 'corrections_requested',
      changed_by: new ObjectId(user.user_id),
      reason: reason,
      created_at: new Date()
    });

    await db.collection('notifications').insertOne({
      user_id: null,
      email: app.email,
      phone: null,
      type: 'corrections_requested',
      subject: 'Corrections Requested',
      message: `Your application for Unit ${app.unit_number} at ${app.property_name || 'Property'} needs corrections. Reason: ${reason}`,
      channel: 'email',
      status: 'sent',
      created_at: new Date()
    });

    await db.collection('audit_logs').insertOne({
      actor_user_id: new ObjectId(user.user_id),
      action: 'chatbot.corrections',
      entity_type: 'tenant_application',
      entity_id: app._id,
      outcome: 'success',
      ip: 'chatbot',
      user_agent: 'chatbot',
      meta: { channel: 'chatbot', reason },
      created_at: new Date()
    });

    return {
      intent: 'correct',
      success: true,
      message: `✏️ Corrections requested for ${appRef}. Reason: ${reason}`,
      data: { application_id: app._id, tenant_email: app.email }
    };
  } catch (err) {
    console.error('Corrections error:', err);
    return { intent: 'correct', success: false, message: 'Corrections request failed.' };
  }
}

// Pending applications
async function handlePending() {
  try {
    const apps = await db.collection('tenant_applications')
      .find({ status: 'submitted' })
      .sort({ created_at: -1 })
      .limit(20)
      .toArray();

    if (apps.length === 0) {
      return {
        intent: 'pending',
        success: true,
        message: '📋 No pending applications.',
        data: []
      };
    }

    const lines = apps.map(a => `• APP-${a._id} - ${a.full_name} - Unit ${a.unit_number} - R${parseFloat(a.monthly_rent || 0).toFixed(2)}`);
    return {
      intent: 'pending',
      success: true,
      message: `📋 Pending Applications:\n${lines.join('\n')}`,
      data: apps
    };
  } catch (err) {
    console.error('Pending error:', err);
    return { intent: 'pending', success: false, message: 'Failed to load pending applications.' };
  }
}

// Unit info
async function handleUnit(unitNumber) {
  if (!unitNumber) {
    return { intent: 'unit', success: false, message: 'Usage: /unit ROOM 1B' };
  }

  try {
    const unit = await db.collection('units').findOne({ unit_number: unitNumber });
    if (!unit) {
      return { intent: 'unit', success: false, message: `❌ Unit ${unitNumber} not found.` };
    }

    const statusEmoji = unit.status === 'Vacant' ? '✅' : '❌';
    return {
      intent: 'unit',
      success: true,
      message: `${statusEmoji} Unit ${unit.unit_number} at ${unit.property_name || 'Property'}\nStatus: ${unit.status}\nRent: R${parseFloat(unit.monthly_rent || 0).toFixed(2)}\nSize: ${unit.size_dimensions || 'N/A'}`,
      data: unit
    };
  } catch (err) {
    console.error('Unit error:', err);
    return { intent: 'unit', success: false, message: 'Unit lookup failed.' };
  }
}

// Book viewing
async function handleViewing(args, user) {
  const argsArr = args.split(/\s+/);
  const unitId = argsArr[0];
  const slotId = argsArr[1];

  if (!unitId || !slotId) {
    return { intent: 'viewing', success: false, message: 'Usage: /viewing unit_id slot_id' };
  }

  try {
    const slot = await db.collection('viewing_slots').findOne({
      _id: new ObjectId(slotId),
      unit_id: new ObjectId(unitId),
      is_available: true
    });

    if (!slot) {
      return { intent: 'viewing', success: false, message: 'Viewing slot not found or unavailable.' };
    }

    await db.collection('viewing_slots').updateOne(
      { _id: new ObjectId(slotId) },
      { $set: { is_available: false } }
    );

    await db.collection('viewing_bookings').insertOne({
      unit_id: new ObjectId(unitId),
      slot_id: new ObjectId(slotId),
      tenant_name: user.full_name || 'Staff',
      tenant_email: user.email || '',
      tenant_phone: user.phone || '',
      status: 'confirmed',
      created_by: new ObjectId(user.user_id),
      created_at: new Date()
    });

    await db.collection('audit_logs').insertOne({
      actor_user_id: new ObjectId(user.user_id),
      action: 'chatbot.viewing_booked',
      entity_type: 'viewing_booking',
      entity_id: new ObjectId(slotId),
      outcome: 'success',
      ip: 'chatbot',
      user_agent: 'chatbot',
      meta: { channel: 'chatbot' },
      created_at: new Date()
    });

    return {
      intent: 'viewing',
      success: true,
      message: `✅ Viewing booked for Unit ${unitId} on ${slot.slot_date} at ${slot.start_time}.`,
      data: slot
    };
  } catch (err) {
    console.error('Viewing error:', err);
    return { intent: 'viewing', success: false, message: 'Viewing booking failed.' };
  }
}

// Available units
async function handleAvailableUnits() {
  try {
    const units = await db.collection('units')
      .find({ status: 'Vacant', archived_at: null })
      .limit(20)
      .toArray();

    if (units.length === 0) {
      return {
        intent: 'available_units',
        success: true,
        message: '🏠 All units are currently occupied. Please check back later.',
        data: []
      };
    }

    const lines = units.map(u => `• Unit ${u.unit_number} at ${u.property_name || 'Property'} - R${parseFloat(u.monthly_rent || 0).toFixed(2)}/month`);
    return {
      intent: 'available_units',
      success: true,
      message: `🏠 Available Units:\n${lines.join('\n')}\n\nReply with 'book viewing' to schedule an appointment.`,
      data: units
    };
  } catch (err) {
    console.error('Available units error:', err);
    return { intent: 'available_units', success: false, message: 'Units lookup failed.' };
  }
}

// Application status
async function handleApplicationStatus(email) {
  try {
    const apps = await db.collection('tenant_applications')
      .find({ email })
      .sort({ created_at: -1 })
      .limit(5)
      .toArray();

    if (apps.length === 0) {
      return {
        intent: 'application_status',
        success: true,
        message: `📋 No applications found for ${email}.`,
        data: []
      };
    }

    const lines = apps.map(a => {
      const emoji = a.status === 'approved' ? '✅' : a.status === 'rejected' ? '❌' : '⏳';
      return `• ${a.contract_reference} - Unit ${a.unit_number} - ${emoji} ${a.status}`;
    });
    return {
      intent: 'application_status',
      success: true,
      message: `📋 Your Applications:\n${lines.join('\n')}`,
      data: apps
    };
  } catch (err) {
    console.error('Application status error:', err);
    return { intent: 'application_status', success: false, message: 'Application lookup failed.' };
  }
}

// Main chatbot endpoint
app.post('/chatbot', async (req, res) => {
  try {
    const { message, channel = 'web', user_id, email } = req.body;

    if (!message) {
      return res.status(400).json({ error: 'Message is required' });
    }

    const intent = detectIntent(message);

    // Staff commands require authentication
    if (intent.intent === 'staff_command') {
      if (!req.user) {
        return res.status(401).json({ error: 'Authentication required for staff commands' });
      }
      intent.user = req.user;
    }

    const result = await processIntent(intent, {
      user_id,
      email,
      full_name: req.user ? req.user.full_name : null
    });

    // Log interaction
    try {
      await db.collection('audit_logs').insertOne({
        actor_user_id: req.user ? new ObjectId(req.user.user_id) : null,
        action: `chatbot.${intent.intent}`,
        entity_type: 'chatbot',
        entity_id: intent.intent,
        outcome: result.success ? 'success' : 'failure',
        ip: req.ip,
        user_agent: req.get('User-Agent') || '',
        meta: { intent, channel, result },
        created_at: new Date()
      });
    } catch (e) {
      console.error('Audit log error:', e);
    }

    res.json(result);
  } catch (err) {
    console.error('Chatbot error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', service: 'chatbot' });
});

// Start server
connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`Chatbot server running on port ${PORT}`);
  });
});

module.exports = app;
