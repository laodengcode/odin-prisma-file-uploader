const express = require('express');
const session = require('express-session');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const bcrypt = require('bcrypt');
const { PrismaClient } = require('@prisma/client');
const { PrismaSessionStore } = require('@quixo3/prisma-session-store');
const path = require('path');
const multer = require('multer');
const methodOverride = require('method-override');
const cloudinary = require('cloudinary').v2;
require('dotenv').config(); // Load environment variables

const prisma = new PrismaClient();
const app = express();

// Cloudinary configuration
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

// Multer configuration for memory storage (for Cloudinary upload)
const storage = multer.memoryStorage();
const upload = multer({ storage: storage });

// View engine setup
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'ejs');

// Serve static files from the 'public' directory
app.use(express.static(path.join(__dirname, 'public')));

// Middleware
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(methodOverride('_method')); // For PUT and DELETE requests from forms
app.use(session({
  secret: process.env.SESSION_SECRET || 'supersecretkey', // Use a strong secret from environment variables
  resave: false,
  saveUninitialized: false,
  store: new PrismaSessionStore(
    prisma,
    {
      checkPeriod: 2 * 60 * 1000, // 2 minutes in milliseconds
      dbRecordIdIsSessionID: true,
    }
  ),
  cookie: {
    maxAge: 1000 * 60 * 60 * 24, // 1 day
    secure: process.env.NODE_ENV === 'production', // Use secure cookies in production
    httpOnly: true,
  },
}));
app.use(passport.initialize());
app.use(passport.session());

// Passport Local Strategy
passport.use(new LocalStrategy(
  { usernameField: 'email' },
  async (email, password, done) => {
    try {
      const user = await prisma.user.findUnique({ where: { email } });
      if (!user) {
        return done(null, false, { message: 'Incorrect email.' });
      }
      const isValidPassword = await bcrypt.compare(password, user.password);
      if (!isValidPassword) {
        return done(null, false, { message: 'Incorrect password.' });
      }
      return done(null, user);
    } catch (err) {
      return done(err);
    }
  }
));

passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const user = await prisma.user.findUnique({ where: { id } });
    done(null, user);
  } catch (err) {
    done(err);
  }
});

// Routes
app.get('/', (req, res) => {
  res.render('index', { user: req.user });
});

app.get('/register', (req, res) => {
  res.render('register');
});

app.post('/register', async (req, res, next) => {
  const { name, email, password } = req.body;
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({
      data: {
        name,
        email,
        password: hashedPassword,
      },
    });
    // Create a root folder for the new user
    await prisma.folder.create({
      data: {
        name: 'My Drive',
        userId: user.id,
      },
    });
    req.login(user, (err) => {
      if (err) return next(err);
      res.redirect('/dashboard');
    });
  } catch (err) {
    console.error(err);
    res.redirect('/register');
  }
});

app.get('/login', (req, res) => {
  res.render('login');
});

app.post('/login', passport.authenticate('local', {
  successRedirect: '/dashboard',
  failureRedirect: '/login',
  failureFlash: false // We'll add flash messages later if needed
}));

app.get('/logout', (req, res) => {
  req.logout((err) => {
    if (err) { return next(err); }
    res.redirect('/');
  });
});

// Protected dashboard route
app.get('/dashboard', isAuthenticated, async (req, res) => {
  try {
    let rootFolder = await prisma.folder.findFirst({
      where: { userId: req.user.id, parentId: null, name: 'My Drive' },
    });

    // If a root folder doesn't exist, create one.
    if (!rootFolder) {
      rootFolder = await prisma.folder.create({
        data: {
          name: 'My Drive',
          userId: req.user.id,
          parentId: null,
        },
      });
    }

    // Fetch the contents of the root folder
    const folderContents = await prisma.folder.findUnique({
      where: { id: rootFolder.id },
      include: {
        children: { include: { files: true, children: true } },
        files: true,
      },
    });

    res.render('dashboard', {
      user: req.user,
      folders: folderContents.children,
      files: folderContents.files,
      currentFolder: rootFolder, // This is the "My Drive" folder
      currentFolderId: rootFolder.id,
    });
  } catch (error) {
    console.error('Error fetching dashboard data:', error);
    res.redirect('/');
  }
});

// Route to view a specific folder
app.get('/folders/:id', isAuthenticated, async (req, res) => {
  try {
    const folderId = req.params.id;
    const folder = await prisma.folder.findUnique({
      where: { id: folderId, userId: req.user.id },
      include: {
        children: { include: { files: true, children: true } }, // Subfolders
        files: true, // Files in this folder
      },
    });

    if (!folder) {
      return res.status(404).send('Folder not found.');
    }

    res.render('dashboard', {
      user: req.user,
      folders: folder.children,
      files: folder.files,
      currentFolder: folder, // Pass the current folder object
      currentFolderId: folder.id,
    });
  } catch (error) {
    console.error('Error fetching folder data:', error);
    res.redirect('/dashboard'); // Redirect to dashboard on error
  }
});

// Folder Routes
app.post('/folders', isAuthenticated, async (req, res) => {
  const { name, parentId } = req.body;
  try {
    await prisma.folder.create({
      data: {
        name,
        userId: req.user.id,
        parentId: parentId || null,
      },
    });
    res.redirect('/dashboard');
  } catch (error) {
    console.error('Error creating folder:', error);
    res.status(500).send('Error creating folder.');
  }
});

app.put('/folders/:id', isAuthenticated, async (req, res) => {
  const { id } = req.params;
  const { name } = req.body;
  try {
    await prisma.folder.update({
      where: { id, userId: req.user.id },
      data: { name },
    });
    res.redirect('/dashboard');
  } catch (error) {
    console.error('Error renaming folder:', error);
    res.status(500).send('Error renaming folder.');
  }
});

app.delete('/folders/:id', isAuthenticated, async (req, res) => {
  const { id } = req.params;
  try {
    await prisma.folder.delete({
      where: { id, userId: req.user.id },
    });
    res.redirect('/dashboard');
  } catch (error) {
    console.error('Error deleting folder:', error);
    res.status(500).send('Error deleting folder.');
  }
});

// File upload route (updated to handle folderId)
app.post(['/upload', '/upload/:folderId'], isAuthenticated, upload.single('myFile'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).send('No file uploaded.');
    }

    const folderId = req.params.folderId || null;
    const userId = req.user.id;

    // File Validation
    const allowedMimeTypes = ['image/jpeg', 'image/png', 'application/pdf', 'text/plain'];
    const maxFileSize = 5 * 1024 * 1024; // 5 MB

    if (!allowedMimeTypes.includes(req.file.mimetype)) {
      return res.status(400).send('Invalid file type. Only JPG, PNG, PDF, and TXT are allowed.');
    }

    if (req.file.size > maxFileSize) {
      return res.status(400).send('File size exceeds the 5MB limit.');
    }

    // Upload to Cloudinary
    const uploadStream = cloudinary.uploader.upload_stream(
      { folder: `odin-prisma-file-uploader/${userId}/${folderId || 'root'}` },
      async (error, result) => {
        if (error) {
          console.error('Cloudinary upload error:', error);
          return res.status(500).send('Error uploading file to cloud.');
        }

        // Save file metadata to database
        await prisma.file.create({
          data: {
            name: req.file.originalname,
            url: result.secure_url,
            publicId: result.public_id,
            size: req.file.size,
            folderId: folderId,
            userId: userId,
          },
        });
        res.redirect('/dashboard');
      }
    );

    uploadStream.end(req.file.buffer);

  } catch (error) {
    console.error('Error uploading file:', error);
    res.status(500).send('Error uploading file.');
  }
});

// File details and download route
app.get('/files/:id', isAuthenticated, async (req, res) => {
  const { id } = req.params;
  try {
    const file = await prisma.file.findUnique({
      where: { id, userId: req.user.id },
    });

    if (!file) {
      return res.status(404).send('File not found.');
    }

    // Redirect to Cloudinary URL for download
    res.redirect(file.url);

  } catch (error) {
    console.error('Error fetching file details or downloading:', error);
    res.status(500).send('Error processing file request.');
  }
});

// Delete file route
app.delete('/files/:id', isAuthenticated, async (req, res) => {
  const { id } = req.params;
  try {
    const file = await prisma.file.findUnique({
      where: { id, userId: req.user.id },
    });

    if (!file) {
      return res.status(404).send('File not found.');
    }

    // Delete from Cloudinary
    await cloudinary.uploader.destroy(file.publicId);

    // Delete from database
    await prisma.file.delete({
      where: { id, userId: req.user.id },
    });
    res.redirect('/dashboard');
  } catch (error) {
    console.error('Error deleting file:', error);
    res.status(500).send('Error deleting file.');
  }
});

// Share Folder Routes
app.post('/folders/:id/share', isAuthenticated, async (req, res) => {
  const { id } = req.params; // Folder ID
  const { duration } = req.body; // e.g., '1d', '10d'

  try {
    const folder = await prisma.folder.findUnique({
      where: { id, userId: req.user.id },
    });

    if (!folder) {
      return res.status(404).send('Folder not found.');
    }

    let expiresAt = new Date();
    const durationValue = parseInt(duration);
    if (duration.endsWith('d')) {
      expiresAt.setDate(expiresAt.getDate() + durationValue);
    } else if (duration.endsWith('h')) {
      expiresAt.setHours(expiresAt.getHours() + durationValue);
    } else { // Default to 1 day if invalid format
      expiresAt.setDate(expiresAt.getDate() + 1);
    }

    const share = await prisma.share.create({
      data: {
        token: require('crypto').randomBytes(16).toString('hex'),
        expiresAt: expiresAt,
        folderId: folder.id,
        userId: req.user.id,
      },
    });

    // Construct the shareable link
    const shareLink = `${req.protocol}://${req.get('host')}/share/${share.token}`;
    res.status(200).json({ shareLink });

  } catch (error) {
    console.error('Error generating share link:', error);
    res.status(500).send('Error generating share link.');
  }
});

// Route to access shared folder (unauthenticated)
app.get('/share/:token', async (req, res) => {
  const { token } = req.params;
  try {
    const share = await prisma.share.findUnique({
      where: { token },
      include: {
        folder: {
          include: { files: true, children: { include: { files: true, children: true } } },
        },
        user: true,
      },
    });

    if (!share || share.expiresAt < new Date()) {
      return res.status(404).send('Share link invalid or expired.');
    }

    res.render('sharedFolder', { folder: share.folder, owner: share.user });

  } catch (error) {
    console.error('Error accessing shared folder:', error);
    res.status(500).send('Error accessing shared folder.');
  }
});

function isAuthenticated(req, res, next) {
  if (req.isAuthenticated()) {
    return next();
  }
  res.redirect('/login');
}

// Start the server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
