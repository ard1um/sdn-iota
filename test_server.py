import urllib.request
import json
import logging

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def make_request(url):
    try:
        with urllib.request.urlopen(url) as response:
            data = json.loads(response.read().decode())
            print(f"Status: {response.getcode()}")
            print(f"Response: {json.dumps(data, indent=2)}")
            return data
    except urllib.error.HTTPError as e:
        print(f"HTTP Error: {e.code} - {e.reason}")
        try:
            error_data = json.loads(e.read().decode())
            print(f"Error details: {json.dumps(error_data, indent=2)}")
        except:
            print("No additional error details available")
    except Exception as e:
        print(f"Error: {str(e)}")
    return None

def test_health():
    print("\nTesting health endpoint:")
    make_request('http://localhost:5000/health')

def test_access(src,dst):
    print("\nTesting access check:")

    make_request(f'http://localhost:5000/check_access/{src}/{dst}')

def test_certificate():
    print("\nTesting certificate check:")
    address = "0xCBE92A3CD0aC44Bc7181AB8FF46ce081c85635e0"  # access control account
    make_request(f'http://localhost:5000/check_certificate/{address}')

def test_all_checks():
    print("\nTesting all checks endpoint:")
    make_request('http://localhost:5000/check_all')

if __name__ == "__main__":
    switch1 = "0xfC5bB55048a6868E931fC657F6D3f9046BBd65f6"  # SWITCH1_ADDRESS
    switch2 = "0x4986F0f34D886E37C4c34BBd0fA70185c1277CCf"  # SWITCH2_ADDRESS
    controller="0xc2D1aa6171c4C49fd8DE03f6dBcCF0ceAB7663AD"
    print("Testing blockchain server...")
    test_health()
    test_certificate()
    test_access(controller,switch1)
    test_all_checks() 