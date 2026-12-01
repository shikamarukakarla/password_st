from analyzer import calculate_entropy

def test_weak_password():
    assert calculate_entropy("123456") < 25

def test_strong_password():
    assert calculate_entropy("Tr0ub4dor&3!xYz9") > 80

if __name__ == "__main__":
    test_weak_password()
    test_strong_password()
    print("All unit tests passed successfully!")
