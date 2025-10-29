import { error } from 'console';
import jwt from 'jsonwebtoken'

/**
 * @param {import("express").Request} req - Express request object
 * @param {import("express").Response} res - Express response object
 * @param {import("express").NextFunction} next - Next middleware function
 */

export const authMiddleware = async (req, res, next) => {
    try {
        const tokenHeader = req.headers["authorization"];

        if(!tokenHeader) {
            return next();
        }

        if(!tokenHeader.startsWith('Bearer')) {
            return res.status(400).json({error: 'Authorization header must begin with Bearer'});
        }

        const token = tokenHeader.split(' ')[1]

        const decoded = jwt.verify(token, process.env.JWT_SECRET)

        req.user = decoded;
        return next();

    } catch (error) {
        next();
    }
}

export const ensureAuthenticated = async (req, res, next) => {
    if(!req.user) {
        return res.status(401).json({error: 'You must be authenticated to use this'})
    }

    next();
}