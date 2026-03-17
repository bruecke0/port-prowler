def validate_ip(ip_address):
    import ipaddress

    try:
        ipaddress.ip_address(ip_address)
        return True
    except ValueError:
        return False