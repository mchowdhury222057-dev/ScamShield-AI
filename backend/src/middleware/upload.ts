import multer from 'multer';
import { MAX_UPLOAD_BYTES } from '../lib/imageType';

/** In-memory single-file upload. Type is verified later by magic bytes, not by the client MIME type. */
export const screenshotUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES, files: 1, fields: 5 },
}).single('file');
