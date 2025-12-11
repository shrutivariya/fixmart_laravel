<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use App\Models\User;
use Illuminate\Support\Facades\Hash;
use Tymon\JWTAuth\Facades\JWTAuth;

class AuthController extends Controller
{
    /**
     * User Signup
     */
    public function register(Request $request)
    {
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
            'password' => Hash::make($request->password),
            'role'     => $request->role,
        ]);

        $token = JWTAuth::fromUser($user);

        return response()->json([
            'success' => true,
            'user'    => $user,
            'token'   => $token
        ], 201);
    }

    /**
     * User Login
     */
    public function login(Request $request)
    {
        $credentials = $request->only('email','password');

        if (!$token = auth('api')->attempt($credentials)) {
            return response()->json(['error' => 'Invalid credentials'], 401);
        }

        return response()->json([
            'success' => true,
            'user'    => auth('api')->user(),
            'token'   => $token
        ]);
    }

    /**
     * User Profile
     */
    public function profile()
    {
        return response()->json(auth('api')->user());
    }

    /**
     * Logout
     */
    public function logout()
    {
        auth('api')->logout();
        return response()->json(['success' => true, 'message' => 'Logged out']);
    }

    /**
     * Refresh Token
     */
    public function refresh()
    {
        return response()->json(['token' => auth('api')->refresh()]);
    }
}
