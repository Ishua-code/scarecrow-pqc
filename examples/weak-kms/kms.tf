resource "aws_kms_key" "weak_rsa"{
    description ="Scarecrow RSA test key"
    customer_master_key_spec="RSA_2048"
    key_usage="SIGN_VERIFY"
}

resource "aws_kms_key" "weak_ecc"{
    description="Scarecrow ECC test key"
    customer_master_key_spec="ECC_NIST_P256"
    key_usage="SIGN_VERIFY"
}

resource "aws_kms_key" "symmetric"{
    description="Scarecrow symmetric test key"
    customer_master_key_spec="SYMMETRIC_DEFAULT"
    key_usage="ENCRYPT_DECRYPT"
}

resource "aws_kms_key" "default_key"{
    description = "Scarecrow default test key"
}