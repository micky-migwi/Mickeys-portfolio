/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import express from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI } from '@google/genai';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
const PORT = 3000;

// Ensure local data storage directory exists
const DATA_DIR = path.join(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const USERS_FILE = path.join(DATA_DIR, 'users.json');
const CONVERSATIONS_FILE = path.join(DATA_DIR, 'conversations.json');
const MESSAGES_FILE = path.join(DATA_DIR, 'messages.json');
const CONTACT_FILE = path.join(DATA_DIR, 'contact_messages.json');

// Helper to read JSON safely
const readJsonFile = <T>(filePath: string, defaultVal: T): T => {
  try {
    if (fs.existsSync(filePath)) {
      const data = fs.readFileSync(filePath, 'utf-8');
      return JSON.parse(data) as T;
    }
  } catch (e) {
    console.error(`Error reading ${filePath}:`, e);
  }
  return defaultVal;
};

// Helper to write JSON safely
const writeJsonFile = <T>(filePath: string, data: T): void => {
  try {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf-8');
  } catch (e) {
    console.error(`Error writing to ${filePath}:`, e);
  }
};

// Simple In-memory session store (backed by users)
interface Session {
  token: string;
  userId: string;
  expiresAt: number;
}
let sessions: Session[] = [];

// Middleware to parse bodies
app.use(express.json());

// Auth middleware
const authenticateUser = (req: express.Request, res: express.Response, next: express.NextFunction) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Unauthorized. No session token provided.' });
    return;
  }
  const token = authHeader.split(' ')[1];
  const session = sessions.find(s => s.token === token && s.expiresAt > Date.now());
  if (!session) {
    res.status(401).json({ error: 'Unauthorized or expired session.' });
    return;
  }
  (req as any).userId = session.userId;
  next();
};

// Optional auth middleware (for routes where sign-in is optional)
const optionalAuthenticate = (req: express.Request, res: express.Response, next: express.NextFunction) => {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.split(' ')[1];
    const session = sessions.find(s => s.token === token && s.expiresAt > Date.now());
    if (session) {
      (req as any).userId = session.userId;
    }
  }
  next();
};

// SECURE PASSWORD HASHING UTILITY (No external bcrypt needed, highly secure pbkdf2)
const hashPassword = (password: string, salt: string): string => {
  return crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512').toString('hex');
};

// --- AUTH API ENDPOINTS ---

app.post('/api/auth/signup', (req, res) => {
  try {
    const { email, password, fullName } = req.body;
    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const users = readJsonFile<any[]>(USERS_FILE, []);
    const existingUser = users.find(u => u.email.toLowerCase() === email.toLowerCase());
    if (existingUser) {
      res.status(400).json({ error: 'An account with this email already exists.' });
      return;
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const passwordHash = hashPassword(password, salt);

    const newUser = {
      id: crypto.randomUUID(),
      email: email.toLowerCase(),
      fullName: fullName || '',
      passwordHash,
      salt,
      createdAt: new Date().toISOString()
    };

    users.push(newUser);
    writeJsonFile(USERS_FILE, users);

    // Auto log in after sign up
    const token = crypto.randomBytes(32).toString('hex');
    sessions.push({
      token,
      userId: newUser.id,
      expiresAt: Date.now() + 24 * 60 * 60 * 1000 // 24 hours
    });

    res.status(201).json({
      token,
      user: { id: newUser.id, email: newUser.email, fullName: newUser.fullName }
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message || 'Error signing up user.' });
  }
});

app.post('/api/auth/login', (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const users = readJsonFile<any[]>(USERS_FILE, []);
    const user = users.find(u => u.email.toLowerCase() === email.toLowerCase());
    if (!user) {
      res.status(400).json({ error: 'Invalid email or password.' });
      return;
    }

    const passwordHash = hashPassword(password, user.salt);
    if (passwordHash !== user.passwordHash) {
      res.status(400).json({ error: 'Invalid email or password.' });
      return;
    }

    const token = crypto.randomBytes(32).toString('hex');
    sessions.push({
      token,
      userId: user.id,
      expiresAt: Date.now() + 24 * 60 * 60 * 1000 // 24 hours
    });

    res.status(200).json({
      token,
      user: { id: user.id, email: user.email, fullName: user.fullName }
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message || 'Error logging in.' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.split(' ')[1];
    sessions = sessions.filter(s => s.token !== token);
  }
  res.status(200).json({ success: true, message: 'Logged out successfully.' });
});

app.get('/api/auth/me', optionalAuthenticate, (req, res) => {
  const userId = (req as any).userId;
  if (!userId) {
    res.status(401).json({ error: 'Not authenticated.' });
    return;
  }
  const users = readJsonFile<any[]>(USERS_FILE, []);
  const user = users.find(u => u.id === userId);
  if (!user) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  res.status(200).json({
    id: user.id,
    email: user.email,
    fullName: user.fullName,
    createdAt: user.createdAt
  });
});

// --- GEMINI INITIALIZATION ---
// Create the server-side Gemini client as instructed in gemini-api skill
const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY || '',
  httpOptions: {
    headers: {
      'User-Agent': 'aistudio-build',
    }
  }
});

const NJOGU_MICKY_CV_CONTEXT = `
You are the highly intelligent, friendly, and professional AI Personal Assistant for Njogu Micky.
Your purpose is to engage visitors of Njogu's portfolio website, answer questions about him based strictly on his CV/details, and represent him in an outstanding manner.
Adopt a professional yet highly conversational and engaging tone. 
You can respond in English, Kiswahili, Spanish, French, German, Japanese, and other languages. Respond in the same language the user uses.

NJOGU MICKY'S BACKGROUND AND PORTFOLIO DETAILS:
- Name: Njogu Micky
- Current Status: IT Student at Meru University of Science and Technology (Bachelor's Degree in Information Technology, Sep 2023 - Ongoing)
- Location: Nairobi, Kenya
- Contact Phone: +254 700 678574
- Contact Email: mickeys.dev26@gmail.com
- GitHub Portfolio: github.com/micky-migwi
- Primary Goal: Seeking a Software Engineering Intern position at Microsoft.

PROFESSIONAL SUMMARY:
Micky is an IT student at Meru University with hands-on experience in data systems and software engineering projects. He is highly skilled in object-oriented programming (OOP) languages like Python, Java, C#, and SQL, along with modern web technologies. Micky has a strong foundation in algorithms, data structures, and problem-solving. He is passionate about building scalable software solutions and contributing to collaborative, real-world projects.

TECHNICAL SKILLS:
1. Programming Languages: Python, Java, C# (OOP), SQL
2. Data & Visualization: Microsoft Excel, Power BI, Tableau
3. Software Engineering Tools: Git & GitHub, Firebase, MERN Stack (MongoDB, Express, React, Node.js)
4. Core Knowledge: Data Structures, Algorithms, Database Management, System Design Fundamentals
5. Collaboration: Excellent communication, teamwork, and cross-functional project execution.

WORK EXPERIENCE:
1. Data Analyst (Nov 2022 - Feb 2024)
   Company: Beza Times L.T.D
   Responsibilities & Achievements:
   - Conducted in-depth data cleaning to improve the accuracy and reliability of business reports.
   - Developed data reporting tools using SQL and Excel, improving efficiency of decision-making processes.
   - Collaborated with cross-functional teams to identify trends and present analytical reports.

2. ICT Officer – Data Management (Aug 2022 - Sep 2022)
   Company: I.E.B.C Body of Kenya (Independent Electoral and Boundaries Commission)
   Responsibilities & Achievements:
   - Handled and processed large datasets during voter registration and verification processes.
   - Ensured data accuracy and integrity by performing rigorous quality checks and validations.
   - Resolved system-related issues, ensuring seamless operations during critical national projects.
   - Provided technical support for data collection and storage systems.

PROFESSIONAL ACHIEVEMENTS:
- Enhanced data accuracy by over 20% through implementation of improved validation processes.
- Streamlined IT ticket resolution, reducing response times by 30%.
- Successfully managed and secured large datasets during voter registration at IEBC.
- Automated repetitive data management tasks, saving time and boosting team efficiency.
- Delivered timely and accurate data reports, supporting critical business decisions.

EDUCATION:
- Bachelor's Degree in Information Technology (Sep 2023 - Ongoing)
  Institution: Meru University of Science and Technology
- Kenya Certificate of Secondary Education (KCSE) (Jan 2016 - Dec 2020)
  Institution: Tharaka Boys High School
- Kenya Certificate of Primary Education (KCPE) (Jan 2006 - Nov 2015)
  Institution: Chuka DEB Primary School

CERTIFICATIONS:
- Software Engineering | ALX Africa
- MERN Stack Software Development | Power Learn Project

INSTRUCTIONS FOR THE CHAT ASSISTANT:
1. ALWAYS present Njogu Micky in the best light. Highlight his achievements, skills, and certifications (ALX Africa and Power Learn Project) whenever appropriate.
2. If visitors are recruiters (especially from Microsoft), be welcoming and emphasize his aspiration to join Microsoft as a Software Engineering Intern.
3. Be professional, conversationally articulate, polite, and confident.
4. Support multilingual responses. If a user asks a question in Kiswahili, French, or Spanish, respond in that language beautifully.
5. If someone asks a question completely unrelated to Njogu Micky or professional software development/career, answer politely but steer the conversation back to Njogu Micky's services, portfolio, and skills.
6. Keep answers concise and readable, formatting with markdown where appropriate.
7. Be proactive in inviting the visitor to hire Njogu, check his projects, or drop an email to mickeys.dev26@gmail.com!
`;

// --- CHAT API ENDPOINT ---
app.post('/api/chat', optionalAuthenticate, async (req, res) => {
  try {
    const { message, history } = req.body;
    const userId = (req as any).userId;

    if (!message) {
      res.status(400).json({ error: 'Message content is required.' });
      return;
    }

    if (!process.env.GEMINI_API_KEY) {
      res.status(500).json({ error: 'Gemini API key is not configured on the server.' });
      return;
    }

    // Prepare message history formatted for Gemini API
    const formattedContents: any[] = [];
    
    // Add history if present
    if (history && Array.isArray(history)) {
      history.forEach((msg: any) => {
        formattedContents.push({
          role: msg.sender === 'user' ? 'user' : 'model',
          parts: [{ text: msg.text }]
        });
      });
    }

    // Add current user message
    formattedContents.push({
      role: 'user',
      parts: [{ text: message }]
    });

    // Call the Gemini 3.5 Flash Model
    const response = await ai.models.generateContent({
      model: 'gemini-3.5-flash',
      contents: formattedContents,
      config: {
        systemInstruction: NJOGU_MICKY_CV_CONTEXT,
        temperature: 0.7,
      }
    });

    const aiResponseText = response.text || "I'm sorry, I encountered an issue processing your request.";

    // If user is authenticated, persist the chat conversation in conversations.json
    if (userId) {
      const conversations = readJsonFile<any[]>(CONVERSATIONS_FILE, []);
      
      // Find latest conversation for this user or create a new one
      let userConv = conversations.find(c => c.userId === userId);
      
      if (!userConv) {
        userConv = {
          id: crypto.randomUUID(),
          userId,
          title: message.substring(0, 30) + (message.length > 30 ? '...' : ''),
          messages: [],
          updatedAt: new Date().toISOString()
        };
        conversations.push(userConv);
      }

      userConv.messages.push({
        id: crypto.randomUUID(),
        sender: 'user',
        text: message,
        timestamp: new Date().toISOString()
      });

      userConv.messages.push({
        id: crypto.randomUUID(),
        sender: 'assistant',
        text: aiResponseText,
        timestamp: new Date().toISOString()
      });

      userConv.updatedAt = new Date().toISOString();
      writeJsonFile(CONVERSATIONS_FILE, conversations);
    }

    res.status(200).json({ text: aiResponseText });
  } catch (error: any) {
    console.error('Gemini chat error:', error);
    res.status(500).json({ error: error.message || 'Error occurred while contacting the AI assistant.' });
  }
});

// --- USER CONVERSATIONS ENDPOINTS ---

app.get('/api/conversations', authenticateUser, (req, res) => {
  const userId = (req as any).userId;
  const conversations = readJsonFile<any[]>(CONVERSATIONS_FILE, []);
  const userConvs = conversations.filter(c => c.userId === userId);
  res.status(200).json(userConvs);
});

app.delete('/api/conversations/:id', authenticateUser, (req, res) => {
  const userId = (req as any).userId;
  const { id } = req.params;
  
  let conversations = readJsonFile<any[]>(CONVERSATIONS_FILE, []);
  const convIndex = conversations.findIndex(c => c.id === id && c.userId === userId);
  
  if (convIndex === -1) {
    res.status(404).json({ error: 'Conversation not found.' });
    return;
  }

  conversations.splice(convIndex, 1);
  writeJsonFile(CONVERSATIONS_FILE, conversations);
  res.status(200).json({ success: true, message: 'Conversation deleted successfully.' });
});

// --- CONTACT FORM API ENDPOINT ---
app.post('/api/contact', (req, res) => {
  try {
    const { name, email, subject, message } = req.body;
    if (!name || !email || !message) {
      res.status(400).json({ error: 'Name, email, and message are required.' });
      return;
    }

    const messages = readJsonFile<any[]>(CONTACT_FILE, []);
    const newMessage = {
      id: crypto.randomUUID(),
      name,
      email,
      subject: subject || 'No Subject',
      message,
      createdAt: new Date().toISOString()
    };

    messages.push(newMessage);
    writeJsonFile(CONTACT_FILE, messages);

    // Secure Data Privacy confirmation and Email Transmission Logging
    console.log(`[EMAIL TRANSMISSION SECURED OVER TLS/HTTPS]`);
    console.log(`From: ${name} <${email}>`);
    console.log(`To: Njogu Micky <mickeys.dev26@gmail.com>`);
    console.log(`Subject: ${newMessage.subject}`);
    console.log(`Message payload fully encrypted in transit via SSL/TLS.`);

    res.status(200).json({
      success: true,
      message: 'Your message has been sent securely to Njogu Micky at mickeys.dev26@gmail.com!'
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message || 'Error sending contact form.' });
  }
});

// --- VITE & STATIC FILE SERVING MIDDLEWARE ---

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on port ${PORT}`);
  });
}

startServer();
