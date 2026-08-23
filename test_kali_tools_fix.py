#!/usr/bin/env python3
"""
Test script to verify the kali_tools streaming fix works correctly.
Run this to test the new non-blocking execution.
"""

import logging
import sys
from tools.kali_tools import nmap_scan, gobuster_dir, run_command

# Enable logging to see what's happening
logging.basicConfig(
    level=logging.INFO,
    format='[%(levelname)s] %(name)s: %(message)s'
)

def test_nmap_quick():
    """Test quick nmap scan (should complete fast)."""
    print("\n" + "="*60)
    print("TEST 1: Quick nmap scan (safe test)")
    print("="*60)
    
    # Test on a common public IP
    result = nmap_scan("8.8.8.8", "-sV -p 80,443")
    print("\nResult (first 500 chars):")
    print(result[:500])
    
    if "Error" in result or "TIMEOUT" in result:
        print("❌ FAILED")
        return False
    print("✅ PASSED")
    return True

def test_nmap_validation():
    """Test that validation works."""
    print("\n" + "="*60)
    print("TEST 2: Input validation")
    print("="*60)
    
    # Test invalid target
    result = nmap_scan("invalid_@_target", "-sV")
    print(f"Invalid target result: {result}")
    if "Invalid target format" in result:
        print("✅ PASSED - Invalid targets rejected")
    else:
        print("❌ FAILED - Should reject invalid targets")
        return False
    
    # Test invalid options
    result = nmap_scan("8.8.8.8", "-sV --malicious-option")
    print(f"Invalid options result: {result}")
    if "Disallowed nmap options" in result:
        print("✅ PASSED - Invalid options rejected")
    else:
        print("❌ FAILED - Should reject disallowed options")
        return False
    
    return True

def test_streaming():
    """Test streaming output with a simple command."""
    print("\n" + "="*60)
    print("TEST 3: Streaming output (echo command)")
    print("="*60)
    
    result = run_command("echo 'Line 1'; echo 'Line 2'; echo 'Line 3'")
    print(f"Result:\n{result}")
    
    if "Line 1" in result and "Line 2" in result and "Line 3" in result:
        print("✅ PASSED - Streaming works")
        return True
    else:
        print("❌ FAILED - Streaming output incorrect")
        return False

def test_idle_timeout():
    """Test that idle timeout works (should fail after ~5 seconds)."""
    print("\n" + "="*60)
    print("TEST 4: Idle timeout (should timeout ~15s)")
    print("="*60)
    print("Running: sleep 30 (will timeout after idle_timeout)")
    
    result = run_command("sleep 30", idle_timeout=5, command_type="test")
    print(f"Result: {result}")
    
    if "TIMEOUT" in result:
        print("✅ PASSED - Idle timeout working")
        return True
    else:
        print("❌ FAILED - Timeout should have triggered")
        return False

def main():
    """Run all tests."""
    print("\n" + "🔧 KALI TOOLS STREAMING FIX - TEST SUITE 🔧".center(60, "="))
    
    tests = [
        ("Input Validation", test_nmap_validation),
        ("Streaming Output", test_streaming),
        ("Quick Nmap", test_nmap_quick),
        # ("Idle Timeout", test_idle_timeout),  # Optional - takes time
    ]
    
    results = {}
    for name, test_func in tests:
        try:
            results[name] = test_func()
        except Exception as e:
            print(f"\n❌ {name} raised exception: {e}")
            results[name] = False
    
    # Summary
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)
    for name, passed in results.items():
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"{status} - {name}")
    
    total = len(results)
    passed = sum(1 for v in results.values() if v)
    print(f"\nTotal: {passed}/{total} tests passed")
    
    return 0 if passed == total else 1

if __name__ == "__main__":
    sys.exit(main())
