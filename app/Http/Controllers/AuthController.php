<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use App\Models\User;
use Exception;
use Illuminate\Support\Facades\Hash;
use PhpParser\Node\Stmt\TryCatch;
use Tymon\JWTAuth\Facades\JWTAuth;

class AuthController extends Controller
{
    /**
     * User Signup
     */
    public function register(Request $request)
    {
        try {
                $request->validate([
                    'name'     => 'required|string|max:255',
                    'email'    => 'required|email|unique:users',
                    'phone'    => 'required|string|unique:users',
                    'password' => 'required|string|min:8|confirmed',
                    'role'     => 'required|in:1,2', // 1=user, 2=provider
                ]);
        
                $user = User::create([
                    'name'     => $request->name,
                    'email'    => $request->email,
                    'phone'    => $request->phone,
                    'password' => $request->password,
                    'role'     => $request->role,
                ]);
        
                $token = JWTAuth::fromUser($user);
        
                return response()->json([
                    'success' => true,
                    'user'    => $user,
                    'token'   => $token
                ], 200);
        } catch (\Exception $e) {
           return response()->json([
                'success' => false,
                'message' => 'Registration failed',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    /**
     * User Login
     */
    public function login(Request $request)
    {
        try {
                $credentials = $request->only('email','password');
                /** @var \Tymon\JWTAuth\JWTGuard $guard */
                $guard = auth('api');
                if (!$token = $guard->attempt($credentials)) {
                    return response()->json(['error' => 'Invalid credentials'], 401);
                }
        
                return response()->json([
                    'success' => true,
                    'user'    => auth('api')->user(),
                    'token'   => $token
                ]);
        } catch (\Exception $e) {
            return response()->json([
                'success' => false,
                'message' => 'Could not create token',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    /**
     * User Profile
     */
    public function profile()
    {
        try {
            return response()->json(auth('api')->user());
        } catch (\Exception $e) {
            return response()->json([
                'success' => false,
                'message' => 'Could not fetch profile',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    /**
     * Logout
     */
    public function logout()
    {
        try {
            /** @var \Tymon\JWTAuth\JWTGuard $guard */
            $guard = auth('api');
            $guard->logout();
            return response()->json(['success' => true, 'message' => 'Logged out']);
        } catch (\Exception $e) {
           return response()->json([
                'success' => false,
                'message' => 'Logout failed',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    /**
     * Refresh Token
     */
    public function refresh()
    {
        try {
            /** @var \Tymon\JWTAuth\JWTGuard $guard */
            $guard = auth('api');
            return response()->json(['token' => $guard->refresh()]);
        } catch (\Exception $e) {
             return response()->json([
                'success' => false,
                'message' => 'Token refresh failed',
                'error'   => $e->getMessage()
            ], 500);
        }
    }
}
