const express = require('express');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const asyncHandler = require('../middleware/asyncHandler');
const requireAuth = require('../middleware/auth');
const dataStore = require('../services/dataStore');

const router = express.Router();
const maxFileSize = 5 * 1024 * 1024;
const FILE_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const allowedTypes = {
  '.pdf': { mimeType: 'application/pdf', signature: (buffer) => buffer.subarray(0, 5).toString() === '%PDF-' },
  '.png': { mimeType: 'image/png', signature: (buffer) => buffer.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])) },
  '.jpg': { mimeType: 'image/jpeg', signature: (buffer) => buffer[0] === 255 && buffer[1] === 216 && buffer[2] === 255 },
  '.jpeg': { mimeType: 'image/jpeg', signature: (buffer) => buffer[0] === 255 && buffer[1] === 216 && buffer[2] === 255 },
  '.txt': { mimeType: 'text/plain', signature: (buffer) => !buffer.includes(0) }
};

function httpError(message, status = 400) {
  const error = new Error(message);
  error.status = status;
  return error;
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: maxFileSize, files: 1 },
  fileFilter: (_req, file, callback) => {
    const extension = path.extname(path.basename(file.originalname)).toLowerCase();
    const type = allowedTypes[extension];
    if (!type || type.mimeType !== file.mimetype) {
      return callback(httpError('Allowed file types are PDF, PNG, JPEG, and TXT.', 400));
    }
    callback(null, true);
  }
});

router.use(requireAuth);

router.get('/', asyncHandler(async (req, res) => {
  const files = await dataStore.listFiles(req.authUser.uid);
  res.json({
    files: files.map(({ id, originalName, mimeType, size, createdAt }) => ({
      id,
      originalName,
      mimeType,
      size,
      createdAt
    }))
  });
}));

router.post('/', (req, res, next) => {
  upload.single('file')(req, res, (error) => {
    if (error) {
      if (error instanceof multer.MulterError) {
        error.status = error.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
      }
      return next(error);
    }
    next();
  });
}, asyncHandler(async (req, res) => {
  if (!req.file) throw httpError('Choose a file to upload.');
  const extension = path.extname(path.basename(req.file.originalname)).toLowerCase();
  const type = allowedTypes[extension];
  if (!type.signature(req.file.buffer)) {
    throw httpError('The file contents do not match an allowed file type.');
  }
  const originalName = path.basename(req.file.originalname)
    .replace(/[^\w.-]/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 120);
  if (!originalName) throw httpError('The filename is invalid.');

  const storageName = `${crypto.randomUUID()}${extension}`;
  await dataStore.uploadObject(req.authUser.uid, storageName, req.file.buffer, type.mimeType);
  try {
    const file = await dataStore.createFile(req.authUser.uid, {
      storageName,
      originalName,
      mimeType: type.mimeType,
      size: req.file.size
    });
    res.status(201).json({
      message: 'File uploaded.',
      file: { id: file.id, originalName: file.originalName, mimeType: file.mimeType, size: file.size }
    });
  } catch (error) {
    await dataStore.deleteObject(req.authUser.uid, storageName);
    throw error;
  }
}));

router.get('/:id', asyncHandler(async (req, res) => {
  if (!FILE_ID_PATTERN.test(req.params.id)) throw httpError('The requested file was not found.', 404);
  const file = await dataStore.getFile(req.authUser.uid, req.params.id);
  if (!file) throw httpError('The requested file was not found.', 404);
  let contents;
  try {
    contents = await dataStore.downloadObject(req.authUser.uid, file.storageName);
  } catch (error) {
    if (error.code === 404 || error.code === 'storage/object-not-found') {
      throw httpError('The requested file was not found.', 404);
    }
    throw error;
  }
  res.set({
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': `attachment; filename="${file.originalName}"`,
    'X-Content-Type-Options': 'nosniff'
  });
  res.send(contents);
}));

router.delete('/:id', asyncHandler(async (req, res) => {
  if (!FILE_ID_PATTERN.test(req.params.id)) throw httpError('The requested file was not found.', 404);
  const file = await dataStore.getFile(req.authUser.uid, req.params.id);
  if (!file) throw httpError('The requested file was not found.', 404);
  await dataStore.deleteObject(req.authUser.uid, file.storageName);
  await dataStore.deleteFile(req.authUser.uid, req.params.id);
  res.json({ message: 'File deleted.' });
}));

module.exports = router;
